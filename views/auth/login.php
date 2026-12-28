<?php

use App\Core\Csrf;

$csrfToken = Csrf::token();

?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Вход — DUSTORE ID</title>
    <link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>
    <main>
        <h1>DUSTORE ID</h1>
        <p>Единая учётная запись DUSTORE.</p>

        <?php if (!empty($error)): ?>
            <p><?= htmlspecialchars($error, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></p>
        <?php endif; ?>

        <input
            type="hidden"
            id="csrf-token"
            value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
        >

        <form action="/login" method="POST">
            <input
                type="hidden"
                name="csrf_token"
                value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
            >

            <div>
                <label for="email">Электронная почта</label>
                <input
                    type="email"
                    id="email"
                    name="email"
                    autocomplete="username"
                    required
                >
            </div>

            <div>
                <label for="password">Пароль</label>
                <input
                    type="password"
                    id="password"
                    name="password"
                    autocomplete="current-password"
                    required
                >
            </div>

            <button type="submit">Войти</button>
        </form>

        <hr>

        <button type="button" id="login-passkey">
            Войти с помощью Passkey
        </button>

        <p id="passkey-message" role="status"></p>

        <p>Нет аккаунта? <a href="/register">Зарегистрироваться</a></p>
    </main>

    <script src="/assets/js/passkeys.js" defer></script>
</body>
</html>