<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Core/Bootstrap.php';

use App\Core\Router;
use App\Controllers\RegistrationController;
use App\Controllers\AuthController;
use App\Controllers\PasskeyController;
use App\Controllers\OAuthController;
use App\Controllers\OAuthTokenController;
use App\Controllers\LegacyMigrationController;

$router = new Router();

$registration = new RegistrationController();
$auth = new AuthController();
$passkey = new PasskeyController();
$oauthController = new OAuthController();
$oauthTokenController = new OAuthTokenController();
$legacyMigration = new LegacyMigrationController();

$router->get('/', [$auth, 'showLogin']);

$router->get('/register', [$registration, 'show']);
$router->post('/register', [$registration, 'register']);

$router->get('/registration-complete', [$registration, 'complete']);
$router->get('/verify-email', [$registration, 'showVerification']);

$router->post('/login', [$auth, 'login']);
$router->get('/account', [$auth, 'account']);
$router->post('/logout', [$auth, 'logout']);

$router->get('/account/security', [$passkey, 'security']);

$router->get('/api/passkeys', [$passkey, 'list']);
$router->post('/api/passkeys/registration/options', [$passkey, 'registrationOptions']);
$router->post('/api/passkeys/registration/verify', [$passkey, 'registrationVerify']);
$router->post('/api/passkeys/authentication/options', [$passkey, 'authenticationOptions']);
$router->post('/api/passkeys/authentication/verify', [$passkey, 'authenticationVerify']);
$router->post('/api/passkeys/delete', [$passkey, 'delete']);

$router->get('/.well-known/openid-configuration', [$oauthController, 'discovery']);
$router->get('/.well-known/jwks.json', [$oauthController, 'jwks']);

$router->get('/oauth/authorize', [$oauthController, 'authorize']);
$router->get('/oauth/continue', [$oauthController, 'continueAuthorization']);
$router->post('/oauth/token', [$oauthTokenController, 'token']);
$router->get('/oauth/userinfo', [$oauthTokenController, 'userinfo']);

$router->post('/internal/migrate-legacy-account', [$legacyMigration, 'migrate']);

$router->get('/health', function () {
    header('Content-Type: application/json');

    echo json_encode([
        'status' => 'ok',
        'service' => 'DUSTORE ID'
    ]);
});

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/';

$router->dispatch($_SERVER['REQUEST_METHOD'], $path);
