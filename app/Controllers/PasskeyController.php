<?php

namespace App\Controllers;

use App\Core\Csrf;
use App\Core\Database;
use App\Repositories\PasskeyRepository;
use App\Services\PasskeyService;
use PDO;
use Throwable;

class PasskeyController
{
    private PDO $db;
    private PasskeyService $passkeys;
    private PasskeyRepository $repository;

    public function __construct()
    {
        $this->db = Database::connection();
        $this->passkeys = new PasskeyService();
        $this->repository = new PasskeyRepository();
    }

    public function security(): void
    {
        $user = $this->authenticatedUser();

        if (!$user) {
            header('Location: /', true, 303);
            exit;
        }

        $csrfToken = Csrf::token();

        require __DIR__ . '/../../views/account/security.php';
    }

    public function registrationOptions(): void
    {
        $user = $this->authenticatedUser();

        if (!$user) {
            $this->json(['error' => 'Требуется авторизация.'], 401);
            return;
        }

        try {
            $userHandle = $user['webauthn_user_handle'];

            if (!is_string($userHandle) || strlen($userHandle) !== 32) {
                $userHandle = random_bytes(32);

                $statement = $this->db->prepare(
                    'UPDATE users
                     SET webauthn_user_handle = :user_handle
                     WHERE id = :user_id'
                );

                $statement->bindValue(':user_handle', $userHandle, PDO::PARAM_LOB);
                $statement->bindValue(':user_id', $user['id'], PDO::PARAM_INT);
                $statement->execute();
            }

            $optionsJson = $this->passkeys->createRegistrationOptions(
                (int) $user['id'],
                $user['email'],
                $user['display_name'] ?: $user['email'],
                $userHandle
            );

            $_SESSION['passkey_registration'] = [
                'user_id' => (int) $user['id'],
                'options' => $optionsJson,
                'expires_at' => time() + 300
            ];

            $this->json([
                'options' => json_decode(
                    $optionsJson,
                    true,
                    512,
                    JSON_THROW_ON_ERROR
                )
            ]);
        } catch (Throwable $e) {
            error_log(
                'DUSTORE ID passkey registration options error: '
                . $e->getMessage()
            );

            $this->json([
                'error' => 'Не удалось начать регистрацию Passkey.'
            ], 500);
        }
    }

    public function registrationVerify(): void
    {
        $body = $this->requestBody();

        if (!$this->verifyCsrf($body)) {
            $this->json(['error' => 'Недействительный запрос.'], 403);
            return;
        }

        $user = $this->authenticatedUser();

        if (!$user) {
            $this->json(['error' => 'Требуется авторизация.'], 401);
            return;
        }

        $state = $_SESSION['passkey_registration'] ?? null;
        unset($_SESSION['passkey_registration']);

        if (
            !is_array($state) ||
            (int) ($state['user_id'] ?? 0) !== (int) $user['id'] ||
            (int) ($state['expires_at'] ?? 0) < time() ||
            !is_string($state['options'] ?? null)
        ) {
            $this->json([
                'error' => 'Срок регистрации истёк. Начните заново.'
            ], 400);
            return;
        }

        if (!is_array($body['credential'] ?? null)) {
            $this->json([
                'error' => 'Некорректный ответ браузера.'
            ], 400);
            return;
        }

        try {
            $credentialJson = json_encode(
                $body['credential'],
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
            );

            $credential = $this->passkeys->verifyRegistration(
                $credentialJson,
                $state['options']
            );

            $name = trim((string) ($body['name'] ?? 'Passkey'));

            if ($name === '') {
                $name = 'Passkey';
            }

            $this->repository->create(
                (int) $user['id'],
                $credential,
                $name
            );

            $this->json(['success' => true]);
        } catch (Throwable $e) {
            error_log(
                'DUSTORE ID passkey registration verification error: '
                . $e->getMessage()
            );

            $this->json([
                'error' => 'Не удалось проверить и сохранить Passkey.'
            ], 400);
        }
    }

    public function authenticationOptions(): void
    {
        try {
            $optionsJson = $this->passkeys->createAuthenticationOptions();

            $_SESSION['passkey_authentication'] = [
                'options' => $optionsJson,
                'expires_at' => time() + 180
            ];

            $this->json([
                'options' => json_decode(
                    $optionsJson,
                    true,
                    512,
                    JSON_THROW_ON_ERROR
                )
            ]);
        } catch (Throwable $e) {
            error_log(
                'DUSTORE ID passkey authentication options error: '
                . $e->getMessage()
            );

            $this->json([
                'error' => 'Не удалось начать вход по Passkey.'
            ], 500);
        }
    }

    public function authenticationVerify(): void
{
    $body = $this->requestBody();

    if (!$this->verifyCsrf($body)) {
        $this->json(['error' => 'Недействительный запрос.'], 403);
        return;
    }

    $state = $_SESSION['passkey_authentication'] ?? null;
    unset($_SESSION['passkey_authentication']);

    if (
        !is_array($state) ||
        (int) ($state['expires_at'] ?? 0) < time() ||
        !is_string($state['options'] ?? null)
    ) {
        $this->json([
            'error' => 'Срок действия запроса истёк. Попробуйте снова.'
        ], 400);
        return;
    }

    if (!is_array($body['credential'] ?? null)) {
        $this->json([
            'error' => 'Некорректный ответ браузера.'
        ], 400);
        return;
    }

    try {
        $credentialData = $body['credential'];
        $credentialId = $credentialData['id'] ?? null;

        if (!is_string($credentialId) || $credentialId === '') {
            $this->json([
                'error' => 'Не удалось определить Passkey.'
            ], 400);
            return;
        }

        $stored = $this->repository->findByCredentialId($credentialId);

        if (!$stored || empty($stored['credential_data'])) {
            $this->json([
                'error' => 'Passkey не найден.'
            ], 401);
            return;
        }

        $userStatement = $this->db->prepare(
            "SELECT
                u.id,
                u.status,
                u.webauthn_user_handle,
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
            $this->json([
                'error' => 'Аккаунт недоступен.'
            ], 401);
            return;
        }

        $record = $this->passkeys->deserializeCredential(
            $stored['credential_data']
        );

        $credentialJson = json_encode(
            $credentialData,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );

        $updatedRecord = $this->passkeys->verifyAuthentication(
            $credentialJson,
            $state['options'],
            $record,
            $record->userHandle
        );

        $this->repository->updateAfterAuthentication(
            (int) $stored['id'],
            $updatedRecord
        );

        session_regenerate_id(true);

        $sessionStatement = $this->db->prepare(
            'INSERT INTO user_sessions
                (user_id, token_hash, user_agent, ip_address, expires_at)
             VALUES
                (:user_id, :token_hash, :user_agent, :ip_address,
                 DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY))'
        );

        $sessionStatement->execute([
            'user_id' => $user['id'],
            'token_hash' => hash('sha256', session_id()),
            'user_agent' => mb_substr(
                $_SERVER['HTTP_USER_AGENT'] ?? '',
                0,
                512
            ),
            'ip_address' => $_SERVER['REMOTE_ADDR'] ?? null
        ]);

        $_SESSION['user_id'] = (int) $user['id'];
        $_SESSION['authenticated'] = true;

        $redirect = !empty($_SESSION['oauth_pending_authorization'])
            ? '/oauth/continue'
            : '/account';

        $this->json([
            'success' => true,
            'redirect' => $redirect
        ]);
    } catch (Throwable $e) {
        error_log(
            'DUSTORE ID passkey authentication error: '
            . $e->getMessage()
        );

        $this->json([
            'error' => 'Не удалось выполнить вход по Passkey.'
        ], 401);
    }
}

    public function list(): void
    {
        $user = $this->authenticatedUser();

        if (!$user) {
            $this->json(['error' => 'Требуется авторизация.'], 401);
            return;
        }

        try {
            $this->json([
                'passkeys' => $this->repository->findByUser(
                    (int) $user['id']
                )
            ]);
        } catch (Throwable $e) {
            error_log(
                'DUSTORE ID passkey list error: '
                . $e->getMessage()
            );

            $this->json([
                'error' => 'Не удалось получить список Passkey.'
            ], 500);
        }
    }

    public function delete(): void
    {
        $body = $this->requestBody();

        if (!$this->verifyCsrf($body)) {
            $this->json(['error' => 'Недействительный запрос.'], 403);
            return;
        }

        $user = $this->authenticatedUser();

        if (!$user) {
            $this->json(['error' => 'Требуется авторизация.'], 401);
            return;
        }

        $id = filter_var(
            $body['id'] ?? null,
            FILTER_VALIDATE_INT
        );

        if (!$id || $id < 1) {
            $this->json([
                'error' => 'Некорректный идентификатор Passkey.'
            ], 400);
            return;
        }

        try {
            $deleted = $this->repository->delete(
                (int) $user['id'],
                $id
            );

            if (!$deleted) {
                $this->json([
                    'error' => 'Passkey не найден.'
                ], 404);
                return;
            }

            $this->json(['success' => true]);
        } catch (Throwable $e) {
            error_log(
                'DUSTORE ID passkey deletion error: '
                . $e->getMessage()
            );

            $this->json([
                'error' => 'Не удалось удалить Passkey.'
            ], 500);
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
                u.webauthn_user_handle,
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

    private function verifyCsrf(array $body): bool
    {
        return Csrf::verify($body['csrf_token'] ?? null);
    }

    private function requestBody(): array
    {
        $json = file_get_contents('php://input');

        if (!is_string($json) || $json === '') {
            return [];
        }

        try {
            $data = json_decode(
                $json,
                true,
                512,
                JSON_THROW_ON_ERROR
            );

            return is_array($data) ? $data : [];
        } catch (Throwable) {
            return [];
        }
    }

    private function json(array $data, int $status = 200): void
    {
        http_response_code($status);

        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');

        echo json_encode(
            $data,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
    }
}