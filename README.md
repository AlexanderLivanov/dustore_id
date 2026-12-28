# DUSTORE ID

Сервис авторизации DUSTORE.

## Требования

- PHP 8.3+
- MySQL
- Composer

## Установка

1. Клонировать репозиторий.
2. Установить зависимости:

   composer install --no-dev --optimize-autoloader

3. Создать конфигурационные файлы в `config/` на основе локальных настроек.
4. Создать ключи подписи:

   mkdir -p storage/keys
   openssl genpkey -algorithm RSA -out storage/keys/private.pem -pkeyopt rsa_keygen_bits:2048
   openssl pkey -in storage/keys/private.pem -pubout -out storage/keys/public.pem

5. Ограничить доступ к приватному ключу:

   chmod 600 storage/keys/private.pem
   chmod 644 storage/keys/public.pem

6. Настроить веб-сервер так, чтобы публичной директорией была `public/`.

## Конфигурация

Файлы с настройками и секретами хранятся локально и не добавляются в Git:

- `config/database.php`
- `config/legacy.php`
- `config/mail.php`
- `config/oauth.php`
- `config/webauthn.php`

## Зависимости

Composer-зависимости устанавливаются командой `composer install`. Каталог `vendor/` не хранится в репозитории.
