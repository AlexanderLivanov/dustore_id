<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Аккаунт — DUSTORE ID</title>
    <link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>
    <main>
        <h1>DUSTORE ID</h1>
        <h2>Ваш аккаунт</h2>
<p><a href="/account/security">Безопасность и Passkey</a></p>
        <p>ID: <?= (int) $user['id'] ?></p>
        <p>Email: <?= htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') ?></p>

        <?php if (!empty($user['username'])): ?>
            <p>Username: <?= htmlspecialchars($user['username'], ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>

        <?php if (!empty($user['display_name'])): ?>
            <p>Имя: <?= htmlspecialchars($user['display_name'], ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>

        <form action="/logout" method="POST">
            <input
                type="hidden"
                name="csrf_token"
                value="<?= htmlspecialchars(\App\Core\Csrf::token(), ENT_QUOTES, 'UTF-8') ?>"
            >
            <button type="submit">Выйти</button>
        </form>
    </main>
</body>
</html>