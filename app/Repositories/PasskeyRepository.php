<?php

namespace App\Repositories;

use App\Core\Database;
use App\Services\PasskeyService;
use PDO;
use Webauthn\CredentialRecord;

class PasskeyRepository
{
    private PDO $db;
    private PasskeyService $passkeys;

    public function __construct()
    {
        $this->db = Database::connection();
        $this->passkeys = new PasskeyService();
    }

    public function create(int $userId, CredentialRecord $credential, string $name): void
    {
        $credentialId = $credential->publicKeyCredentialId;

        $statement = $this->db->prepare(
            "INSERT INTO user_credentials (
                user_id,
                type,
                name,
                credential_id,
                credential_id_hash,
                public_key,
                sign_count,
                transports,
                credential_data
            ) VALUES (
                :user_id,
                'passkey',
                :name,
                :credential_id,
                :credential_id_hash,
                :public_key,
                :sign_count,
                :transports,
                :credential_data
            )"
        );

        $statement->execute([
            'user_id' => $userId,
            'name' => mb_substr(trim($name), 0, 100),
            'credential_id' => self::base64UrlEncode($credentialId),
            'credential_id_hash' => hash('sha256', $credentialId),
            'public_key' => base64_encode($credential->credentialPublicKey),
            'sign_count' => $credential->counter,
            'transports' => json_encode($credential->transports, JSON_THROW_ON_ERROR),
            'credential_data' => $this->passkeys->serializeCredential($credential)
        ]);
    }

    public function findByCredentialId(string $credentialId): ?array
    {
        $rawId = self::base64UrlDecode($credentialId);

        if ($rawId === false) {
            return null;
        }

        $statement = $this->db->prepare(
            "SELECT *
             FROM user_credentials
             WHERE type = 'passkey'
               AND credential_id_hash = :credential_id_hash
             LIMIT 1"
        );

        $statement->execute([
            'credential_id_hash' => hash('sha256', $rawId)
        ]);

        $credential = $statement->fetch(PDO::FETCH_ASSOC);

        return $credential ?: null;
    }

    public function findByUser(int $userId): array
    {
        $statement = $this->db->prepare(
            "SELECT id, name, created_at, last_used_at
             FROM user_credentials
             WHERE user_id = :user_id
               AND type = 'passkey'
             ORDER BY created_at DESC"
        );

        $statement->execute(['user_id' => $userId]);

        return $statement->fetchAll(PDO::FETCH_ASSOC);
    }

    public function updateAfterAuthentication(
        int $credentialId,
        CredentialRecord $credential
    ): void {
        $statement = $this->db->prepare(
            "UPDATE user_credentials
             SET credential_data = :credential_data,
                 sign_count = :sign_count,
                 last_used_at = UTC_TIMESTAMP()
             WHERE id = :id
               AND type = 'passkey'"
        );

        $statement->execute([
            'credential_data' => $this->passkeys->serializeCredential($credential),
            'sign_count' => $credential->counter,
            'id' => $credentialId
        ]);
    }

    public function delete(int $userId, int $credentialId): bool
    {
        $statement = $this->db->prepare(
            "DELETE FROM user_credentials
             WHERE id = :id
               AND user_id = :user_id
               AND type = 'passkey'"
        );

        $statement->execute([
            'id' => $credentialId,
            'user_id' => $userId
        ]);

        return $statement->rowCount() > 0;
    }

    public static function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $value): string|false
    {
        $value = strtr($value, '-_', '+/');
        $padding = strlen($value) % 4;

        if ($padding !== 0) {
            $value .= str_repeat('=', 4 - $padding);
        }

        return base64_decode($value, true);
    }
}