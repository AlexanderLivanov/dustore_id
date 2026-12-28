<?php

namespace App\Controllers;

use App\Core\Csrf;
use App\Core\Database;
use App\Services\MailService;
use PDO;
use Throwable;

class RegistrationController
{
    public function show(): void
    {
        require __DIR__ . '/../../views/auth/register.php';
    }

    public function register(): void
    {
        if (!Csrf::verify($_POST['csrf_token'] ?? null)) {
            http_response_code(403);
            echo 'Недействительный запрос. Обновите страницу.';
            return;
        }

        $email = mb_strtolower(trim($_POST['email'] ?? ''), 'UTF-8');
        $password = $_POST['password'] ?? '';

        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email, 'UTF-8') > 254) {
            $this->showError('Введите корректный адрес электронной почты.');
            return;
        }

        $passwordLength = mb_strlen($password, 'UTF-8');

        if ($passwordLength < 12 || $passwordLength > 128) {
            $this->showError('Пароль должен содержать от 12 до 128 символов.');
            return;
        }

        if (!defined('PASSWORD_ARGON2ID')) {
            http_response_code(500);
            echo 'На сервере недоступен Argon2id.';
            return;
        }

        $db = Database::connection();

        $token = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $token);
        $passwordHash = password_hash($password, PASSWORD_ARGON2ID);

        try {
            $db->beginTransaction();

            $check = $db->prepare(
                'SELECT id FROM user_emails WHERE email = :email LIMIT 1'
            );
            $check->execute(['email' => $email]);

            if ($check->fetch()) {
                $db->rollBack();
                $this->showError('Не удалось создать аккаунт с указанными данными.');
                return;
            }

            $userStatement = $db->prepare(
                'INSERT INTO users () VALUES ()'
            );
            $userStatement->execute();

            $userId = (int) $db->lastInsertId();

            $emailStatement = $db->prepare(
                'INSERT INTO user_emails (user_id, email, is_primary)
                 VALUES (:user_id, :email, 1)'
            );
            $emailStatement->execute([
                'user_id' => $userId,
                'email' => $email
            ]);

            $emailId = (int) $db->lastInsertId();

            $credentialStatement = $db->prepare(
                "INSERT INTO user_credentials (user_id, type, name, password_hash)
                 VALUES (:user_id, 'password', 'Основной пароль', :password_hash)"
            );
            $credentialStatement->execute([
                'user_id' => $userId,
                'password_hash' => $passwordHash
            ]);

            $tokenStatement = $db->prepare(
                "INSERT INTO email_tokens
                    (user_id, email_id, token_hash, purpose, expires_at)
                 VALUES
                    (:user_id, :email_id, :token_hash, 'verify_email',
                     DATE_ADD(UTC_TIMESTAMP(), INTERVAL 24 HOUR))"
            );
            $tokenStatement->execute([
                'user_id' => $userId,
                'email_id' => $emailId,
                'token_hash' => $tokenHash
            ]);

            MailService::sendVerificationEmail($email, $token);

            $db->commit();

            $_SESSION['registration_email'] = $email;

            header('Location: /registration-complete', true, 303);
            exit;
        } catch (Throwable $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }

            error_log('DUSTORE ID registration error: ' . $e->getMessage());

            $this->showError('Не удалось завершить регистрацию. Проверьте данные и попробуйте позже.');
        }
    }

    public function complete(): void
    {
        require __DIR__ . '/../../views/auth/registration-complete.php';
    }

    public function showVerification(): void
{
    $token = $_GET['token'] ?? '';

    if (!is_string($token) || !preg_match('/^[a-f0-9]{64}$/', $token)) {
        $this->showError('Ссылка подтверждения недействительна или повреждена.');
        return;
    }

    $db = Database::connection();

    try {
        $db->beginTransaction();

        $statement = $db->prepare(
            "SELECT id, email_id
             FROM email_tokens
             WHERE token_hash = :token_hash
               AND purpose = 'verify_email'
               AND used_at IS NULL
               AND expires_at > UTC_TIMESTAMP()
             LIMIT 1
             FOR UPDATE"
        );

        $statement->execute([
            'token_hash' => hash('sha256', $token)
        ]);

        $record = $statement->fetch(PDO::FETCH_ASSOC);

        if (!$record) {
            $db->rollBack();
            $this->showError('Ссылка уже использована или срок её действия истёк.');
            return;
        }

        $emailStatement = $db->prepare(
            'UPDATE user_emails
             SET verified_at = UTC_TIMESTAMP()
             WHERE id = :email_id'
        );

        $emailStatement->execute([
            'email_id' => $record['email_id']
        ]);

        $tokenStatement = $db->prepare(
            'UPDATE email_tokens
             SET used_at = UTC_TIMESTAMP()
             WHERE id = :id'
        );

        $tokenStatement->execute([
            'id' => $record['id']
        ]);

        $db->commit();

        require __DIR__ . '/../../views/auth/email-verified.php';
    } catch (Throwable $e) {
        if ($db->inTransaction()) {
            $db->rollBack();
        }

        error_log('DUSTORE ID email verification error: ' . $e->getMessage());

        $this->showError('Не удалось подтвердить адрес электронной почты.');
    }
}

    public function verify(): void
    {
        if (!Csrf::verify($_POST['csrf_token'] ?? null)) {
            http_response_code(403);
            echo 'Недействительный запрос. Обновите страницу.';
            return;
        }

        $token = $_POST['token'] ?? '';

        if (!is_string($token) || !preg_match('/^[a-f0-9]{64}$/', $token)) {
            $this->showError('Недействительная ссылка подтверждения.');
            return;
        }

        $db = Database::connection();

        try {
            $db->beginTransaction();

            $statement = $db->prepare(
                "SELECT id, email_id
                 FROM email_tokens
                 WHERE token_hash = :token_hash
                   AND purpose = 'verify_email'
                   AND used_at IS NULL
                   AND expires_at > UTC_TIMESTAMP()
                 LIMIT 1
                 FOR UPDATE"
            );

            $statement->execute([
                'token_hash' => hash('sha256', $token)
            ]);

            $record = $statement->fetch(PDO::FETCH_ASSOC);

            if (!$record) {
                $db->rollBack();
                $this->showError('Ссылка подтверждения недействительна или срок её действия истёк.');
                return;
            }

            $emailStatement = $db->prepare(
                'UPDATE user_emails
                 SET verified_at = UTC_TIMESTAMP()
                 WHERE id = :email_id'
            );

            $emailStatement->execute([
                'email_id' => $record['email_id']
            ]);

            $tokenStatement = $db->prepare(
                'UPDATE email_tokens
                 SET used_at = UTC_TIMESTAMP()
                 WHERE id = :id'
            );

            $tokenStatement->execute([
                'id' => $record['id']
            ]);

            $db->commit();

            require __DIR__ . '/../../views/auth/email-verified.php';
        } catch (Throwable $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }

            error_log('DUSTORE ID email verification error: ' . $e->getMessage());

            $this->showError('Не удалось подтвердить адрес электронной почты.');
        }
    }

    private function showError(string $message): void
    {
        $error = $message;
        require __DIR__ . '/../../views/auth/error.php';
    }
}