<?php

declare(strict_types=1);

require_once __DIR__ . '/../../vendor/autoload.php';

spl_autoload_register(function (string $class): void {
    $prefix = 'App\\';

    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $file = __DIR__ . '/../' . str_replace('\\', '/', $relative) . '.php';

    if (is_file($file)) {
        require $file;
    }
});

date_default_timezone_set('UTC');

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');

session_name('dustore_id_session');

session_set_cookie_params([
    'lifetime' => 2592000,
    'path' => '/',
    'domain' => 'id.dustore.ru',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax'
]);

ini_set('session.gc_maxlifetime', '2592000');
session_start();