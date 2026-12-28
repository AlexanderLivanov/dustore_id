<?php

namespace App\Controllers;

use App\Core\Csrf;
use App\Core\Database;
use App\Services\LegacyAccountService;
use PDO;
use Throwable;

class AuthController
{
    public function showLogin(): void
    {
        require __DIR__ . '/../../views/auth/login.php';
    }

    public function login(): void
    {
        if (!Csrf::verify($_POST['csrf_token'] ?? null)) {
            http_response_code(403);
            echo 'Недействительный запрос. Обновите страницу.';
            return;
        }

        $email = mb_strtolower(trim($_POST['email'] ?? ''), 'UTF-8');
        $password = $_POST['password'] ?? '';

        if (
            !filter_var($email, FILTER_VALIDATE_EMAIL) ||
            !is_string($password) ||
            $password === ''
        ) {
            $this->showLoginError();
            return;
        }

        $db = Database::connection();

        $findUser = function () use ($db, $email): array|false {
            $statement = $db->prepare(
                "SELECT
                    u.id AS user_id,
                    u.status,
                    ue.email,
                    ue.verified_at,
                    uc.id AS credential_id,
                    uc.password_hash
                 FROM user_emails ue
                 INNER JOIN users u ON u.id = ue.user_id
                 INNER JOIN user_credentials uc ON uc.user_id = u.id
                 WHERE ue.email = :email
                   AND uc.type = 'password'
                 LIMIT 1"
            );

            $statement->execute(['email' => $email]);

            return $statement->fetch(PDO::FETCH_ASSOC);
        };

        $user = $findUser();

        if (!$user) {
            try {
                (new LegacyAccountService())->migrate($email, $password);
            } catch (Throwable $e) {
                error_log('DUSTORE legacy migration request failed: ' . $e->getMessage());
            }

            $user = $findUser();
        }

        if (
            !$user ||
            $user['status'] !== 'active' ||
            $user['verified_at'] === null ||
            !is_string($user['password_hash']) ||
            !password_verify($password, $user['password_hash'])
        ) {
            $this->showLoginError();
            return;
        }

        try {
            if (password_needs_rehash($user['password_hash'], PASSWORD_ARGON2ID)) {
                $newHash = password_hash($password, PASSWORD_ARGON2ID);

                $update = $db->prepare(
                    'UPDATE user_credentials
                     SET password_hash = :password_hash
                     WHERE id = :id'
                );

                $update->execute([
                    'password_hash' => $newHash,
                    'id' => $user['credential_id']
                ]);
            }

            session_regenerate_id(true);

            $sessionHash = hash('sha256', session_id());

            $sessionStatement = $db->prepare(
                'INSERT INTO user_sessions
                    (user_id, token_hash, user_agent, ip_address, expires_at)
                 VALUES
                    (:user_id, :token_hash, :user_agent, :ip_address,
                     DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY))'
            );

            $sessionStatement->execute([
                'user_id' => $user['user_id'],
                'token_hash' => $sessionHash,
                'user_agent' => mb_substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 512),
                'ip_address' => $_SERVER['REMOTE_ADDR'] ?? null
            ]);

            $_SESSION['user_id'] = (int) $user['user_id'];
            $_SESSION['authenticated'] = true;

            if (!empty($_SESSION['oauth_pending_authorization'])) {
                header('Location: /oauth/continue', true, 303);
                exit;
            }

            header('Location: /account', true, 303);
            exit;
        } catch (Throwable $e) {
            error_log('DUSTORE ID login error: ' . $e->getMessage());
            $this->showLoginError();
        }
    }

    public function account(): void
    {
        if (empty($_SESSION['authenticated']) || empty($_SESSION['user_id'])) {
            header('Location: /', true, 303);
            exit;
        }

        $db = Database::connection();

        $statement = $db->prepare(
            "SELECT u.id, ue.email, u.username, u.display_name
             FROM user_sessions s
             INNER JOIN users u ON u.id = s.user_id
             INNER JOIN user_emails ue ON ue.user_id = u.id AND ue.is_primary = 1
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

        if (!$user) {
            $_SESSION = [];
            session_regenerate_id(true);

            header('Location: /', true, 303);
            exit;
        }

        $update = $db->prepare(
            'UPDATE user_sessions
             SET last_used_at = UTC_TIMESTAMP()
             WHERE token_hash = :token_hash'
        );

        $update->execute([
            'token_hash' => hash('sha256', session_id())
        ]);

        require __DIR__ . '/../../views/account/index.php';
    }

    public function logout(): void
    {
        if (!Csrf::verify($_POST['csrf_token'] ?? null)) {
            http_response_code(403);
            echo 'Недействительный запрос.';
            return;
        }

        if (!empty($_SESSION['authenticated'])) {
            $db = Database::connection();

            $statement = $db->prepare(
                'UPDATE user_sessions
                 SET revoked_at = UTC_TIMESTAMP()
                 WHERE token_hash = :token_hash'
            );

            $statement->execute([
                'token_hash' => hash('sha256', session_id())
            ]);
        }

        $_SESSION = [];
        session_regenerate_id(true);

        header('Location: /', true, 303);
        exit;
    }

    private function showLoginError(): void
    {
        $error = 'Неверный email или пароль. Если адрес ещё не подтверждён, сначала подтвердите его.';
        require __DIR__ . '/../../views/auth/login.php';
    }
}
