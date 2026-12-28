<?php

namespace App\Controllers;

use App\Core\Database;
use App\Repositories\OAuthRepository;
use App\Services\JwtService;
use PDO;
use Throwable;

class OAuthController
{
    private array $config;
    private JwtService $jwt;
    private OAuthRepository $repository;
    private PDO $db;

    public function __construct()
    {
        $this->config = require __DIR__ . '/../../config/oauth.php';
        $this->jwt = new JwtService();
        $this->repository = new OAuthRepository();
        $this->db = Database::connection();
    }

    public function discovery(): void
    {
        $issuer = $this->config['issuer'];

        $this->json([
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer . '/oauth/authorize',
            'token_endpoint' => $issuer . '/oauth/token',
            'userinfo_endpoint' => $issuer . '/oauth/userinfo',
            'jwks_uri' => $issuer . '/.well-known/jwks.json',
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'scopes_supported' => ['openid', 'profile', 'email'],
            'claims_supported' => [
                'sub',
                'iss',
                'aud',
                'exp',
                'iat',
                'auth_time',
                'nonce',
                'name',
                'preferred_username',
                'email',
                'email_verified'
            ],
            'grant_types_supported' => [
                'authorization_code',
                'refresh_token'
            ],
            'token_endpoint_auth_methods_supported' => [
                'client_secret_basic',
                'client_secret_post',
                'none'
            ],
            'code_challenge_methods_supported' => ['S256']
        ]);
    }

    public function jwks(): void
    {
        try {
            $this->json($this->jwt->jwks());
        } catch (Throwable $e) {
            error_log('DUSTORE ID JWKS error: ' . $e->getMessage());
            $this->json(['error' => 'server_error'], 500);
        }
    }

    public function authorize(): void
    {
        $clientId = trim((string) ($_GET['client_id'] ?? ''));
        $redirectUri = (string) ($_GET['redirect_uri'] ?? '');
        $responseType = (string) ($_GET['response_type'] ?? '');
        $scope = trim((string) ($_GET['scope'] ?? ''));
        $state = (string) ($_GET['state'] ?? '');
        $nonce = (string) ($_GET['nonce'] ?? '');
        $challenge = (string) ($_GET['code_challenge'] ?? '');
        $challengeMethod = (string) ($_GET['code_challenge_method'] ?? '');

        if (
            $clientId === '' ||
            $redirectUri === '' ||
            $responseType !== 'code' ||
            $state === '' ||
            strlen($state) > 512 ||
            !preg_match('/^[A-Za-z0-9._~-]+$/', $challenge) ||
            strlen($challenge) !== 43 ||
            $challengeMethod !== 'S256'
        ) {
            $this->errorPage('Некорректный запрос авторизации.', 400);
            return;
        }

        $scopes = preg_split('/\s+/', $scope, -1, PREG_SPLIT_NO_EMPTY);

        if (
            !in_array('openid', $scopes, true) ||
            array_diff($scopes, ['openid', 'profile', 'email'])
        ) {
            $this->errorPage('Запрошены неподдерживаемые права доступа.', 400);
            return;
        }

        if ($nonce !== '' && strlen($nonce) > 255) {
            $this->errorPage('Некорректный nonce.', 400);
            return;
        }

        $client = $this->repository->findClient($clientId);

        if (
            !$client ||
            !$this->repository->redirectUriAllowed(
                (int) $client['id'],
                $redirectUri
            )
        ) {
            $this->errorPage('Приложение или адрес возврата не разрешены.', 400);
            return;
        }

        $request = [
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'scope' => implode(' ', $scopes),
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256'
        ];

        $user = $this->authenticatedUser();

        if (!$user) {
            $_SESSION['oauth_pending_authorization'] = [
                'request' => $request,
                'expires_at' => time() + 600
            ];

            header('Location: /', true, 303);
            exit;
        }

        $this->issueAuthorizationCode($client, $user, $request);
    }

    public function continueAuthorization(): void
    {
        $pending = $_SESSION['oauth_pending_authorization'] ?? null;

        if (
            !is_array($pending) ||
            !is_array($pending['request'] ?? null) ||
            (int) ($pending['expires_at'] ?? 0) < time()
        ) {
            unset($_SESSION['oauth_pending_authorization']);
            header('Location: /account', true, 303);
            exit;
        }

        $user = $this->authenticatedUser();

        if (!$user) {
            header('Location: /', true, 303);
            exit;
        }

        unset($_SESSION['oauth_pending_authorization']);

        $request = $pending['request'];
        $client = $this->repository->findClient($request['client_id']);

        if (
            !$client ||
            !$this->repository->redirectUriAllowed(
                (int) $client['id'],
                $request['redirect_uri']
            )
        ) {
            $this->errorPage('Приложение больше не доступно.', 400);
            return;
        }

        $this->issueAuthorizationCode($client, $user, $request);
    }

    private function issueAuthorizationCode(
        array $client,
        array $user,
        array $request
    ): void {
        try {
            $code = JwtService::base64UrlEncode(random_bytes(32));
            $codeHash = hash('sha256', $code);

            $statement = $this->db->prepare(
                'INSERT INTO oauth_authorization_codes (
                    code_hash,
                    client_id,
                    user_id,
                    redirect_uri,
                    scope,
                    nonce,
                    code_challenge,
                    code_challenge_method,
                    expires_at
                ) VALUES (
                    :code_hash,
                    :client_id,
                    :user_id,
                    :redirect_uri,
                    :scope,
                    :nonce,
                    :code_challenge,
                    :code_challenge_method,
                    DATE_ADD(UTC_TIMESTAMP(), INTERVAL 5 MINUTE)
                )'
            );

            $statement->execute([
                'code_hash' => $codeHash,
                'client_id' => $client['id'],
                'user_id' => $user['id'],
                'redirect_uri' => $request['redirect_uri'],
                'scope' => $request['scope'],
                'nonce' => $request['nonce'] !== '' ? $request['nonce'] : null,
                'code_challenge' => $request['code_challenge'],
                'code_challenge_method' => 'S256'
            ]);

            $separator = str_contains($request['redirect_uri'], '?') ? '&' : '?';

            $url = $request['redirect_uri']
                . $separator
                . http_build_query([
                    'code' => $code,
                    'state' => $request['state']
                ], '', '&', PHP_QUERY_RFC3986);

            header('Cache-Control: no-store');
            header('Location: ' . $url, true, 303);
            exit;
        } catch (Throwable $e) {
            error_log('DUSTORE ID authorization error: ' . $e->getMessage());
            $this->errorPage('Не удалось выполнить авторизацию.', 500);
        }
    }

    private function authenticatedUser(): ?array
    {
        if (
            empty($_SESSION['authenticated']) ||
            empty($_SESSION['user_id'])
        ) {
            return null;
        }

        $statement = $this->db->prepare(
            "SELECT
                u.id,
                u.status,
                u.display_name,
                u.username,
                ue.email,
                ue.verified_at
             FROM user_sessions s
             INNER JOIN users u ON u.id = s.user_id
             INNER JOIN user_emails ue
                ON ue.user_id = u.id
               AND ue.is_primary = 1
             WHERE s.token_hash = :token_hash
               AND s.user_id = :user_id
               AND s.revoked_at IS NULL
               AND s.expires_at > UTC_TIMESTAMP()
               AND u.status = 'active'
             LIMIT 1"
        );

        $statement->execute([
            'token_hash' => hash('sha256', session_id()),
            'user_id' => $_SESSION['user_id']
        ]);

        $user = $statement->fetch(PDO::FETCH_ASSOC);

        if (!$user || $user['verified_at'] === null) {
            return null;
        }

        return $user;
    }

    private function errorPage(string $message, int $status): void
    {
        http_response_code($status);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');

        echo '<!DOCTYPE html><html lang="ru"><meta charset="UTF-8">';
        echo '<title>DUSTORE ID</title><body>';
        echo '<h1>DUSTORE ID</h1><p>';
        echo htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        echo '</p><a href="/">Вернуться</a></body></html>';
    }

    private function json(array $data, int $status = 200): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: public, max-age=300');
        header('X-Content-Type-Options: nosniff');

        echo json_encode(
            $data,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
    }
}