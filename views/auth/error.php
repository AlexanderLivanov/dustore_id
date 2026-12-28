<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Ошибка — DUSTORE ID</title>
    <link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>
    <main>
        <h1>Не удалось выполнить действие</h1>
        <p><?= htmlspecialchars($error, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></p>
        <a href="/register">Вернуться к регистрации</a>
    </main>
</body>
</html>