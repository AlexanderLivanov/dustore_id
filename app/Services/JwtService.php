<?php

namespace App\Services;

use RuntimeException;

class JwtService
{
    private array $config;
    private string $privateKey;
    private string $publicKey;

    public function __construct()
    {
        $this->config = require __DIR__ . '/../../config/oauth.php';

        $this->privateKey = file_get_contents($this->config['private_key']);
        $this->publicKey = file_get_contents($this->config['public_key']);

        if (!$this->privateKey || !$this->publicKey) {
            throw new RuntimeException('OAuth signing keys are unavailable.');
        }
    }

    public function encode(array $claims): string
    {
        $header = [
            'typ' => 'JWT',
            'alg' => 'RS256',
            'kid' => $this->config['key_id']
        ];

        $encodedHeader = self::base64UrlEncode(
            json_encode($header, JSON_THROW_ON_ERROR)
        );

        $encodedPayload = self::base64UrlEncode(
            json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)
        );

        $data = $encodedHeader . '.' . $encodedPayload;

        $key = openssl_pkey_get_private($this->privateKey);

        if (!$key) {
            throw new RuntimeException('Unable to load private key.');
        }

        $signature = '';

        if (!openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('JWT signing failed.');
        }

        return $data . '.' . self::base64UrlEncode($signature);
    }

    public function decodeAndVerify(string $token): array
    {
        $parts = explode('.', $token);

        if (count($parts) !== 3) {
            throw new RuntimeException('Invalid JWT.');
        }

        [$headerPart, $payloadPart, $signaturePart] = $parts;

        $header = json_decode(
            self::base64UrlDecode($headerPart),
            true,
            512,
            JSON_THROW_ON_ERROR
        );

        if (
            ($header['alg'] ?? null) !== 'RS256' ||
            ($header['kid'] ?? null) !== $this->config['key_id']
        ) {
            throw new RuntimeException('Unsupported JWT algorithm or key.');
        }

        $signature = self::base64UrlDecode($signaturePart);

        $key = openssl_pkey_get_public($this->publicKey);

        if (!$key) {
            throw new RuntimeException('Unable to load public key.');
        }

        $valid = openssl_verify(
            $headerPart . '.' . $payloadPart,
            $signature,
            $key,
            OPENSSL_ALGO_SHA256
        );

        if ($valid !== 1) {
            throw new RuntimeException('Invalid JWT signature.');
        }

        $claims = json_decode(
            self::base64UrlDecode($payloadPart),
            true,
            512,
            JSON_THROW_ON_ERROR
        );

        if (!is_array($claims)) {
            throw new RuntimeException('Invalid JWT claims.');
        }

        if (($claims['iss'] ?? null) !== $this->config['issuer']) {
            throw new RuntimeException('Invalid JWT issuer.');
        }

        if (isset($claims['exp']) && $claims['exp'] < time()) {
            throw new RuntimeException('JWT expired.');
        }

        return $claims;
    }

    public function jwks(): array
    {
        $key = openssl_pkey_get_public($this->publicKey);
        $details = openssl_pkey_get_details($key);

        if (!$details || $details['type'] !== OPENSSL_KEYTYPE_RSA) {
            throw new RuntimeException('Invalid RSA public key.');
        }

        return [
            'keys' => [
                [
                    'kty' => 'RSA',
                    'use' => 'sig',
                    'alg' => 'RS256',
                    'kid' => $this->config['key_id'],
                    'n' => self::base64UrlEncode($details['rsa']['n']),
                    'e' => self::base64UrlEncode($details['rsa']['e'])
                ]
            ]
        ];
    }

    public static function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $value): string|false
    {
        $value = strtr($value, '-_', '+/');
        $value .= str_repeat('=', (4 - strlen($value) % 4) % 4);

        return base64_decode($value, true);
    }
}