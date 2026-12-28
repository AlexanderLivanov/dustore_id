<?php

use App\Core\Csrf;

$csrfToken = Csrf::token();

?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Подтверждение почты — DUSTORE ID</title>
    <link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>
    <main>
        <h1>Подтверждение электронной почты</h1>
        <p>Нажмите кнопку ниже, чтобы подтвердить адрес электронной почты.</p>

        <form action="/verify-email" method="POST">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
            <input type="hidden" name="token" value="<?= htmlspecialchars($token, ENT_QUOTES, 'UTF-8') ?>">

            <button type="submit">Подтвердить email</button>
        </form>
    </main>
</body>
</html>