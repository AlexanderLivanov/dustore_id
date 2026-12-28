<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Database;
use PDO;
use RuntimeException;
use Throwable;

class LegacyAccountService
{
    public function verifyCredentials(string $email, string $password): ?array
    {
        $config = require __DIR__ . '/../../config/legacy.php';

        $key = '';

        if (isset($config['secret']) && is_string($config['secret'])) {
            $key = trim($config['secret']);
        } elseif (isset($config['key_file']) && is_string($config['key_file'])) {
            $keyFile = $config['key_file'];

            if (is_file($keyFile) && is_readable($keyFile)) {
                $key = trim((string) file_get_contents($keyFile));
            }
        }

        if ($key === '') {
            throw new RuntimeException('Legacy migration key is unavailable.');
        }

        $curl = curl_init($config['verification_url']);

        curl_setopt_array($curl, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query([
                'email' => $email,
                'password' => $password
            ]),
            CURLOPT_HTTPHEADER => [
                'Accept: application/json',
                'Content-Type: application/x-www-form-urlencoded',
                'X-Dustore-Migration-Key: ' . $key
            ],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2
        ]);

        $response = curl_exec($curl);
        $status = (int) curl_getinfo($curl, CURLINFO_HTTP_CODE);
        $error = curl_error($curl);

        curl_close($curl);

        if ($response === false) {
            error_log('Legacy verification connection failed: ' . $error);
            throw new RuntimeException('Legacy verification service unavailable.');
        }

        if ($status === 401) {
            return null;
        }

        if ($status !== 200) {
            error_log('Legacy verification returned HTTP ' . $status);
            throw new RuntimeException('Legacy verification service error.');
        }

        $data = json_decode($response, true);

        if (
            !is_array($data) ||
            ($data['success'] ?? false) !== true ||
            !isset($data['email']) ||
            !is_string($data['email']) ||
            mb_strtolower($data['email'], 'UTF-8') !== $email
        ) {
            throw new RuntimeException('Invalid legacy verification response.');
        }

        return $data;
    }

    public function migrate(string $email, string $password): bool
    {
        $profile = $this->verifyCredentials($email, $password);

        if ($profile === null) {
            return false;
        }

        $passwordHash = password_hash($password, PASSWORD_ARGON2ID);

        if (!is_string($passwordHash)) {
            throw new RuntimeException('Password hashing failed.');
        }

        $firstName = trim((string) ($profile['first_name'] ?? ''));
        $lastName = trim((string) ($profile['last_name'] ?? ''));

        $displayName = trim($firstName . ' ' . $lastName);

        if ($displayName === '') {
            $displayName = null;
        } else {
            $displayName = mb_substr($displayName, 0, 64, 'UTF-8');
        }

        $db = Database::connection();

        try {
            $db->beginTransaction();

            $existing = $db->prepare(
                'SELECT id
                 FROM user_emails
                 WHERE email = :email
                 LIMIT 1
                 FOR UPDATE'
            );

            $existing->execute(['email' => $email]);

            if ($existing->fetchColumn()) {
                $db->rollBack();
                return false;
            }

            $userStatement = $db->prepare(
                'INSERT INTO users (display_name)
                 VALUES (:display_name)'
            );

            $userStatement->execute([
                'display_name' => $displayName
            ]);

            $userId = (int) $db->lastInsertId();

            $emailStatement = $db->prepare(
                'INSERT INTO user_emails (
                    user_id,
                    email,
                    is_primary,
                    verified_at
                ) VALUES (
                    :user_id,
                    :email,
                    1,
                    UTC_TIMESTAMP()
                )'
            );

            $emailStatement->execute([
                'user_id' => $userId,
                'email' => $email
            ]);

            $credentialStatement = $db->prepare(
                "INSERT INTO user_credentials (
                    user_id,
                    type,
                    name,
                    password_hash
                ) VALUES (
                    :user_id,
                    'password',
                    'Основной пароль',
                    :password_hash
                )"
            );

            $credentialStatement->execute([
                'user_id' => $userId,
                'password_hash' => $passwordHash
            ]);

            $db->commit();

            return true;
        } catch (Throwable $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }

            if ((string) $e->getCode() !== '23000') {
                error_log('Legacy account migration error: ' . $e->getMessage());
            }

            return false;
        }
    }
}
