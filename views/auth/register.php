<?php

use App\Core\Csrf;

$csrfToken = Csrf::token();

?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Регистрация — DUSTORE ID</title>
    <link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>
    <main>
        <h1>DUSTORE ID</h1>
        <p>Создание единой учётной записи DUSTORE.</p>

        <form action="/register" method="POST">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

            <div>
                <label for="email">Электронная почта</label>
                <input
                    type="email"
                    id="email"
                    name="email"
                    maxlength="254"
                    autocomplete="email"
                    required
                >
            </div>

            <div>
                <label for="password">Пароль</label>
                <input
                    type="password"
                    id="password"
                    name="password"
                    minlength="12"
                    maxlength="128"
                    autocomplete="new-password"
                    required
                >
            </div>

            <button type="submit">Создать аккаунт</button>
        </form>

        <p>Уже есть аккаунт? <a href="/">Войти</a></p>
    </main>
</body>
</html>