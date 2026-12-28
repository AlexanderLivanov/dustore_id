<?php

namespace App\Repositories;

use App\Core\Database;
use PDO;

class OAuthRepository
{
    private PDO $db;

    public function __construct()
    {
        $this->db = Database::connection();
    }

    public function createClient(
        string $clientId,
        string $secretHash,
        string $name,
        string $type,
        array $redirectUris
    ): int {
        $this->db->beginTransaction();

        try {
            $statement = $this->db->prepare(
                'INSERT INTO oauth_clients (
                    client_id,
                    client_secret_hash,
                    name,
                    type,
                    is_active
                ) VALUES (
                    :client_id,
                    :secret_hash,
                    :name,
                    :type,
                    1
                )'
            );

            $statement->execute([
                'client_id' => $clientId,
                'secret_hash' => $secretHash,
                'name' => $name,
                'type' => $type
            ]);

            $id = (int) $this->db->lastInsertId();

            $redirectStatement = $this->db->prepare(
                'INSERT INTO oauth_redirect_uris (
                    client_id,
                    redirect_uri
                ) VALUES (
                    :client_id,
                    :redirect_uri
                )'
            );

            foreach ($redirectUris as $uri) {
                $redirectStatement->execute([
                    'client_id' => $id,
                    'redirect_uri' => $uri
                ]);
            }

            $this->db->commit();

            return $id;
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }

            throw $e;
        }
    }

    public function findClient(string $clientId): ?array
    {
        $statement = $this->db->prepare(
            'SELECT *
             FROM oauth_clients
             WHERE client_id = :client_id
               AND is_active = 1
             LIMIT 1'
        );

        $statement->execute(['client_id' => $clientId]);

        return $statement->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    public function getRedirectUris(int $clientDatabaseId): array
    {
        $statement = $this->db->prepare(
            'SELECT redirect_uri
             FROM oauth_redirect_uris
             WHERE client_id = :client_id'
        );

        $statement->execute(['client_id' => $clientDatabaseId]);

        return array_column(
            $statement->fetchAll(PDO::FETCH_ASSOC),
            'redirect_uri'
        );
    }

    public function redirectUriAllowed(
        int $clientDatabaseId,
        string $redirectUri
    ): bool {
        $statement = $this->db->prepare(
            'SELECT 1
             FROM oauth_redirect_uris
             WHERE client_id = :client_id
               AND redirect_uri = :redirect_uri
             LIMIT 1'
        );

        $statement->execute([
            'client_id' => $clientDatabaseId,
            'redirect_uri' => $redirectUri
        ]);

        return (bool) $statement->fetchColumn();
    }

    public function verifyClientSecret(
        array $client,
        string $secret
    ): bool {
        if (
            $client['type'] !== 'confidential' ||
            empty($client['client_secret_hash'])
        ) {
            return false;
        }

        return password_verify(
            $secret,
            $client['client_secret_hash']
        );
    }
}