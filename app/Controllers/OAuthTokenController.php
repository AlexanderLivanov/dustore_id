<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Database;
use App\Repositories\OAuthRepository;
use App\Services\JwtService;
use PDO;
use Throwable;

class OAuthTokenController
{
    private PDO $db;
    private JwtService $jwt;
    private OAuthRepository $repository;
    private array $config;

    public function __construct()
    {
        $this->db = Database::connection();
        $this->jwt = new JwtService();
        $this->repository = new OAuthRepository();
        $this->config = require __DIR__ . '/../../config/oauth.php';
    }

    public function token(): void
    {
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            header('Allow: POST');
            $this->respond(['error' => 'invalid_request'], 405);
            return;
        }

        
        $grantType = (string) ($_POST['grant_type'] ?? '');

        if ($grantType === 'refresh_token') {
            $this->refreshToken();
            return;
        }

        if ($grantType !== 'authorization_code') {
            $this->respond([
                'error' => 'unsupported_grant_type',
                'error_description' => 'Неподдерживаемый тип авторизации.'
            ], 400);
            return;
        }


        $code = (string) ($_POST['code'] ?? '');
        $redirectUri = (string) ($_POST['redirect_uri'] ?? '');
        $verifier = (string) ($_POST['code_verifier'] ?? '');

        if (
            $code === '' ||
            $redirectUri === '' ||
            !preg_match('/^[A-Za-z0-9._~-]{43,128}$/', $verifier)
        ) {
            $this->respond(['error' => 'invalid_request'], 400);
            return;
        }

        [$clientId, $clientSecret] = $this->clientCredentials();

        if ($clientId === '' || $clientSecret === '') {
            $this->respond([
                'error' => 'invalid_client',
                'error_description' => 'Не переданы данные клиента.'
            ], 401);
            return;
        }

        $client = $this->repository->findClient($clientId);

        if (
            !$client ||
            !$this->repository->verifyClientSecret($client, $clientSecret)
        ) {
            header('WWW-Authenticate: Basic realm="DUSTORE ID"');

            $this->respond(['error' => 'invalid_client'], 401);
            return;
        }

        $expectedChallenge = JwtService::base64UrlEncode(
            hash('sha256', $verifier, true)
        );

        try {
            $this->db->beginTransaction();

            $statement = $this->db->prepare(
                'SELECT *
                 FROM oauth_authorization_codes
                 WHERE code_hash = :code_hash
                   AND client_id = :client_id
                   AND redirect_uri = :redirect_uri
                   AND used_at IS NULL
                   AND expires_at > UTC_TIMESTAMP()
                 LIMIT 1
                 FOR UPDATE'
            );

            $statement->execute([
                'code_hash' => hash('sha256', $code),
                'client_id' => $client['id'],
                'redirect_uri' => $redirectUri
            ]);

            $authorization = $statement->fetch(PDO::FETCH_ASSOC);

            if (
                !$authorization ||
                $authorization['code_challenge_method'] !== 'S256' ||
                !hash_equals(
                    $authorization['code_challenge'],
                    $expectedChallenge
                )
            ) {
                $this->db->rollBack();
                $this->respond(['error' => 'invalid_grant'], 400);
                return;
            }

            $userStatement = $this->db->prepare(
                "SELECT
                    u.id,
                    u.status,
                    u.display_name,
                    u.username,
                    ue.email,
                    ue.verified_at
                 FROM users u
                 INNER JOIN user_emails ue
                    ON ue.user_id = u.id
                   AND ue.is_primary = 1
                 WHERE u.id = :user_id
                 LIMIT 1"
            );

            $userStatement->execute([
                'user_id' => $authorization['user_id']
            ]);

            $user = $userStatement->fetch(PDO::FETCH_ASSOC);

            if (
                !$user ||
                $user['status'] !== 'active' ||
                $user['verified_at'] === null
            ) {
                $this->db->rollBack();
                $this->respond(['error' => 'invalid_grant'], 400);
                return;
            }

            $usedStatement = $this->db->prepare(
                'UPDATE oauth_authorization_codes
                 SET used_at = UTC_TIMESTAMP()
                 WHERE id = :id
                   AND used_at IS NULL
                   AND expires_at > UTC_TIMESTAMP()'
            );

            $usedStatement->execute([
                'id' => $authorization['id']
            ]);

            if ($usedStatement->rowCount() !== 1) {
                $this->db->rollBack();
                $this->respond(['error' => 'invalid_grant'], 400);
                return;
            }

            $now = time();
            $accessTokenTtl = (int) $this->config['access_token_ttl'];
            $issuer = $this->config['issuer'];
            $scope = $authorization['scope'];
            $scopes = preg_split('/\s+/', trim($scope), -1, PREG_SPLIT_NO_EMPTY);

            $accessToken = $this->jwt->encode([
                'iss' => $issuer,
                'sub' => (string) $user['id'],
                'aud' => $clientId,
                'iat' => $now,
                'exp' => $now + $accessTokenTtl,
                'jti' => bin2hex(random_bytes(16)),
                'client_id' => $clientId,
                'scope' => $scope
            ]);

            $authTime = strtotime($authorization['created_at'] . ' UTC');

            $idTokenClaims = [
                'iss' => $issuer,
                'sub' => (string) $user['id'],
                'aud' => $clientId,
                'iat' => $now,
                'exp' => $now + $accessTokenTtl,
                'auth_time' => $authTime ?: $now
            ];

            if (!empty($authorization['nonce'])) {
                $idTokenClaims['nonce'] = $authorization['nonce'];
            }

            if (in_array('profile', $scopes, true)) {
                if (!empty($user['display_name'])) {
                    $idTokenClaims['name'] = $user['display_name'];
                }

                if (!empty($user['username'])) {
                    $idTokenClaims['preferred_username'] = $user['username'];
                }
            }

            if (in_array('email', $scopes, true)) {
                $idTokenClaims['email'] = $user['email'];
                $idTokenClaims['email_verified'] = true;
            }

            $idToken = $this->jwt->encode($idTokenClaims);

            $refreshToken = JwtService::base64UrlEncode(
                random_bytes(48)
            );

            $refreshStatement = $this->db->prepare(
                'INSERT INTO oauth_refresh_tokens (
                    token_hash,
                    client_id,
                    user_id,
                    scope,
                    expires_at
                ) VALUES (
                    :token_hash,
                    :client_id,
                    :user_id,
                    :scope,
                    DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY)
                )'
            );

            $refreshStatement->execute([
                'token_hash' => hash('sha256', $refreshToken),
                'client_id' => $client['id'],
                'user_id' => $user['id'],
                'scope' => $scope
            ]);

            $this->db->commit();

            $this->respond([
                'access_token' => $accessToken,
                'token_type' => 'Bearer',
                'expires_in' => $accessTokenTtl,
                'refresh_token' => $refreshToken,
                'id_token' => $idToken,
                'scope' => $scope
            ]);
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }

            error_log(
                'DUSTORE ID token endpoint error: ' . $e->getMessage()
            );

            $this->respond(['error' => 'server_error'], 500);
        }
    }


public function userinfo(): void
{
    $authorization = $_SERVER['HTTP_AUTHORIZATION'] ?? '';

    if (!preg_match('/^Bearer\s+(.+)$/i', $authorization, $matches)) {
        $this->respond(['error' => 'invalid_token'], 401);
        return;
    }

    try {
        $claims = $this->jwt->decodeAndVerify(trim($matches[1]));

        $clientId = $claims['aud'] ?? null;
        $subject = $claims['sub'] ?? null;
        $scopes = preg_split(
            '/\s+/',
            trim((string) ($claims['scope'] ?? '')),
            -1,
            PREG_SPLIT_NO_EMPTY
        );

        if (
            !is_string($clientId) ||
            !is_string($subject) ||
            !in_array('openid', $scopes, true)
        ) {
            $this->respond(['error' => 'invalid_token'], 401);
            return;
        }

        $client = $this->repository->findClient($clientId);

        if (!$client) {
            $this->respond(['error' => 'invalid_token'], 401);
            return;
        }

        $statement = $this->db->prepare(
            "SELECT
                u.id,
                u.status,
                u.display_name,
                u.username,
                ue.email,
                ue.verified_at
             FROM users u
             INNER JOIN user_emails ue
                ON ue.user_id = u.id
               AND ue.is_primary = 1
             WHERE u.id = :user_id
             LIMIT 1"
        );

        $statement->execute(['user_id' => $subject]);
        $user = $statement->fetch(PDO::FETCH_ASSOC);

        if (
            !$user ||
            $user['status'] !== 'active' ||
            $user['verified_at'] === null
        ) {
            $this->respond(['error' => 'invalid_token'], 401);
            return;
        }

        $result = [
            'sub' => (string) $user['id']
        ];

        if (in_array('profile', $scopes, true)) {
            if (!empty($user['display_name'])) {
                $result['name'] = $user['display_name'];
            }

            if (!empty($user['username'])) {
                $result['preferred_username'] = $user['username'];
            }
        }

        if (in_array('email', $scopes, true)) {
            $result['email'] = $user['email'];
            $result['email_verified'] = true;
        }

        $this->respond($result);
    } catch (Throwable $e) {
        $this->respond(['error' => 'invalid_token'], 401);
    }
}

private function refreshToken(): void
{
    $refreshToken = (string) ($_POST['refresh_token'] ?? '');

    if ($refreshToken === '') {
        $this->respond(['error' => 'invalid_request'], 400);
        return;
    }

    [$clientId, $clientSecret] = $this->clientCredentials();

    if ($clientId === '' || $clientSecret === '') {
        $this->respond(['error' => 'invalid_client'], 401);
        return;
    }

    $client = $this->repository->findClient($clientId);

    if (
        !$client ||
        !$this->repository->verifyClientSecret($client, $clientSecret)
    ) {
        $this->respond(['error' => 'invalid_client'], 401);
        return;
    }

    try {
        $this->db->beginTransaction();

        $statement = $this->db->prepare(
            'SELECT *
             FROM oauth_refresh_tokens
             WHERE token_hash = :token_hash
               AND client_id = :client_id
               AND revoked_at IS NULL
               AND expires_at > UTC_TIMESTAMP()
             LIMIT 1
             FOR UPDATE'
        );

        $statement->execute([
            'token_hash' => hash('sha256', $refreshToken),
            'client_id' => $client['id']
        ]);

        $stored = $statement->fetch(PDO::FETCH_ASSOC);

        if (!$stored) {
            $this->db->rollBack();
            $this->respond(['error' => 'invalid_grant'], 400);
            return;
        }

        $userStatement = $this->db->prepare(
            "SELECT
                u.id,
                u.status,
                u.display_name,
                u.username,
                ue.email,
                ue.verified_at
             FROM users u
             INNER JOIN user_emails ue
                ON ue.user_id = u.id
               AND ue.is_primary = 1
             WHERE u.id = :user_id
             LIMIT 1"
        );

        $userStatement->execute([
            'user_id' => $stored['user_id']
        ]);

        $user = $userStatement->fetch(PDO::FETCH_ASSOC);

        if (
            !$user ||
            $user['status'] !== 'active' ||
            $user['verified_at'] === null
        ) {
            $this->db->rollBack();
            $this->respond(['error' => 'invalid_grant'], 400);
            return;
        }

        $revokeStatement = $this->db->prepare(
            'UPDATE oauth_refresh_tokens
             SET revoked_at = UTC_TIMESTAMP()
             WHERE id = :id
               AND revoked_at IS NULL'
        );

        $revokeStatement->execute(['id' => $stored['id']]);

        if ($revokeStatement->rowCount() !== 1) {
            $this->db->rollBack();
            $this->respond(['error' => 'invalid_grant'], 400);
            return;
        }

        $now = time();
        $ttl = (int) $this->config['access_token_ttl'];
        $scope = $stored['scope'];
        $scopes = preg_split(
            '/\s+/',
            trim($scope),
            -1,
            PREG_SPLIT_NO_EMPTY
        );

        $accessToken = $this->jwt->encode([
            'iss' => $this->config['issuer'],
            'sub' => (string) $user['id'],
            'aud' => $clientId,
            'iat' => $now,
            'exp' => $now + $ttl,
            'jti' => bin2hex(random_bytes(16)),
            'client_id' => $clientId,
            'scope' => $scope
        ]);

        $idClaims = [
            'iss' => $this->config['issuer'],
            'sub' => (string) $user['id'],
            'aud' => $clientId,
            'iat' => $now,
            'exp' => $now + $ttl
        ];

        if (in_array('profile', $scopes, true)) {
            if (!empty($user['display_name'])) {
                $idClaims['name'] = $user['display_name'];
            }

            if (!empty($user['username'])) {
                $idClaims['preferred_username'] = $user['username'];
            }
        }

        if (in_array('email', $scopes, true)) {
            $idClaims['email'] = $user['email'];
            $idClaims['email_verified'] = true;
        }

        $idToken = $this->jwt->encode($idClaims);

        $newRefreshToken = JwtService::base64UrlEncode(
            random_bytes(48)
        );

        $insertStatement = $this->db->prepare(
            'INSERT INTO oauth_refresh_tokens (
                token_hash,
                client_id,
                user_id,
                scope,
                expires_at
            ) VALUES (
                :token_hash,
                :client_id,
                :user_id,
                :scope,
                DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY)
            )'
        );

        $insertStatement->execute([
            'token_hash' => hash('sha256', $newRefreshToken),
            'client_id' => $client['id'],
            'user_id' => $user['id'],
            'scope' => $scope
        ]);

        $this->db->commit();

        $this->respond([
            'access_token' => $accessToken,
            'token_type' => 'Bearer',
            'expires_in' => $ttl,
            'refresh_token' => $newRefreshToken,
            'id_token' => $idToken,
            'scope' => $scope
        ]);
    } catch (Throwable $e) {
        if ($this->db->inTransaction()) {
            $this->db->rollBack();
        }

        error_log(
            'DUSTORE ID refresh token error: ' . $e->getMessage()
        );

        $this->respond(['error' => 'server_error'], 500);
    }
}


    private function clientCredentials(): array
    {
        $clientId = '';
        $clientSecret = '';

        $authorization = $_SERVER['HTTP_AUTHORIZATION'] ?? '';

        if (preg_match('/^Basic\s+(.+)$/i', $authorization, $matches)) {
            $decoded = base64_decode($matches[1], true);

            if ($decoded !== false && str_contains($decoded, ':')) {
                [$clientId, $clientSecret] = explode(':', $decoded, 2);
            }
        }

        if ($clientId === '') {
            $clientId = (string) ($_POST['client_id'] ?? '');
            $clientSecret = (string) ($_POST['client_secret'] ?? '');
        }

        return [$clientId, $clientSecret];
    }

    private function respond(array $data, int $status = 200): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('Pragma: no-cache');
        header('X-Content-Type-Options: nosniff');

        echo json_encode(
            $data,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
    }
}
