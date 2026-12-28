<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Database;
use App\Repositories\OAuthRepository;
use PDO;
use Throwable;

class LegacyMigrationController
{
    public function migrate(): void
    {
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');

        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            $this->respond(405, ['error' => 'method_not_allowed']);
            return;
        }

        $clientId = trim((string) ($_POST['client_id'] ?? ''));
        $clientSecret = (string) ($_POST['client_secret'] ?? '');
        $email = mb_strtolower(trim((string) ($_POST['email'] ?? '')), 'UTF-8');
        $passwordHash = (string) ($_POST['password_hash'] ?? '');
        $displayName = trim((string) ($_POST['display_name'] ?? ''));

        if (
            $clientId === '' ||
            $clientSecret === '' ||
            !filter_var($email, FILTER_VALIDATE_EMAIL) ||
            mb_strlen($email, 'UTF-8') > 254 ||
            $passwordHash === '' ||
            mb_strlen($displayName, 'UTF-8') > 64
        ) {
            $this->respond(400, ['error' => 'invalid_request']);
            return;
        }

        $config = require __DIR__ . '/../../config/oauth.php';

        if (
            empty($config['legacy_migration_client_id']) ||
            !hash_equals($config['legacy_migration_client_id'], $clientId)
        ) {
            $this->respond(401, ['error' => 'invalid_client']);
            return;
        }

        try {
            $oauthRepository = new OAuthRepository();
            $client = $oauthRepository->findClient($clientId);

            if (
                !$client ||
                !$oauthRepository->verifyClientSecret($client, $clientSecret)
            ) {
                $this->respond(401, ['error' => 'invalid_client']);
                return;
            }

            $passwordInfo = password_get_info($passwordHash);

            if (
                ($passwordInfo['algoName'] ?? '') !== 'bcrypt' ||
                !preg_match('/^\$2[aby]\$12\$/', $passwordHash)
            ) {
                $this->respond(400, ['error' => 'invalid_password_hash']);
                return;
            }

            $db = Database::connection();
            $db->beginTransaction();

            $existing = $db->prepare(
                'SELECT id
                 FROM user_emails
                 WHERE email = :email
                 LIMIT 1
                 FOR UPDATE'
            );

            $existing->execute(['email' => $email]);

            if ($existing->fetch(PDO::FETCH_ASSOC)) {
                $db->rollBack();
                $this->respond(409, ['error' => 'account_already_exists']);
                return;
            }

            $userStatement = $db->prepare(
                'INSERT INTO users (display_name)
                 VALUES (:display_name)'
            );

            $userStatement->execute([
                'display_name' => $displayName !== '' ? $displayName : null
            ]);

            $userId = (int) $db->lastInsertId();

            $emailStatement = $db->prepare(
                'INSERT INTO user_emails
                    (user_id, email, is_primary, verified_at)
                 VALUES
                    (:user_id, :email, 1, UTC_TIMESTAMP())'
            );

            $emailStatement->execute([
                'user_id' => $userId,
                'email' => $email
            ]);

            $credentialStatement = $db->prepare(
                "INSERT INTO user_credentials
                    (user_id, type, name, password_hash)
                 VALUES
                    (:user_id, 'password', 'Основной пароль', :password_hash)"
            );

            $credentialStatement->execute([
                'user_id' => $userId,
                'password_hash' => $passwordHash
            ]);

            $db->commit();

            $this->respond(201, [
                'success' => true,
                'sub' => (string) $userId,
                'email' => $email
            ]);
        } catch (Throwable $e) {
            if (isset($db) && $db instanceof PDO && $db->inTransaction()) {
                $db->rollBack();
            }

            error_log('DUSTORE ID legacy migration error: ' . $e->getMessage());

            $this->respond(500, ['error' => 'server_error']);
        }
    }

    private function respond(int $status, array $data): void
    {
        http_response_code($status);
        echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }
}