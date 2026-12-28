<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Безопасность — DUSTORE ID</title>
    <link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>
    <main>
        <h1>DUSTORE ID</h1>
        <h2>Безопасность аккаунта</h2>

        <p>Управление ключами Passkey.</p>

        <input
            type="hidden"
            id="csrf-token"
            value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
        >

        <section>
            <h3>Ваши Passkey</h3>
            <div id="passkey-list">
                <p>Загрузка...</p>
            </div>

            <button type="button" id="add-passkey">
                Добавить Passkey
            </button>
        </section>

        <p id="passkey-message" role="status"></p>

        <p><a href="/account">Вернуться в аккаунт</a></p>
    </main>

    <script src="/assets/js/passkeys.js" defer></script>
</body>
</html>