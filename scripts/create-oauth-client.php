<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Core/Bootstrap.php';

use App\Repositories\OAuthRepository;
use App\Services\JwtService;

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}

if ($argc < 3) {
    fwrite(STDERR, "Usage: php create-oauth-client.php \"Name\" \"Redirect URI\"\n");
    exit(1);
}

$name = trim($argv[1]);
$redirectUri = trim($argv[2]);

if ($name === '' || !filter_var($redirectUri, FILTER_VALIDATE_URL)) {
    fwrite(STDERR, "Invalid client name or redirect URI.\n");
    exit(1);
}

$clientId = 'dustore_' . bin2hex(random_bytes(16));
$clientSecret = JwtService::base64UrlEncode(random_bytes(48));
$secretHash = password_hash($clientSecret, PASSWORD_DEFAULT);

$repository = new OAuthRepository();

$repository->createClient(
    $clientId,
    $secretHash,
    $name,
    'confidential',
    [$redirectUri]
);

echo "Client created successfully.\n";
echo "Name: {$name}\n";
echo "Client ID: {$clientId}\n";
echo "Client Secret: {$clientSecret}\n";
echo "Redirect URI: {$redirectUri}\n";
