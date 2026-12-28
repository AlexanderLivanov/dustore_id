<?php

namespace App\Services;

use PHPMailer\PHPMailer\PHPMailer;

class MailService
{
    public static function sendVerificationEmail(string $email, string $token): void
    {
        $config = require __DIR__ . '/../../config/mail.php';

        $url = 'https://id.dustore.ru/verify-email?token=' . urlencode($token);

        $mail = new PHPMailer(true);

        $mail->isSMTP();
        $mail->Host = $config['host'];
        $mail->SMTPAuth = true;
        $mail->Username = $config['username'];
        $mail->Password = $config['password'];
        $mail->Port = (int) $config['port'];

        if ($config['encryption'] === 'tls') {
            $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        } elseif ($config['encryption'] === 'ssl') {
            $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
        }

        $mail->CharSet = 'UTF-8';
        $mail->setFrom($config['from_email'], $config['from_name']);
        $mail->addAddress($email);

        $mail->isHTML(true);
        $mail->Subject = 'Подтверждение электронной почты — DUSTORE ID';

        $safeUrl = htmlspecialchars($url, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $mail->Body = '
            <h2>DUSTORE ID</h2>
            <p>Для подтверждения электронной почты перейдите по ссылке:</p>
            <p><a href="' . $safeUrl . '">Подтвердить email</a></p>
            <p>Ссылка действительна в течение 24 часов.</p>
            <p>Если вы не регистрировали аккаунт, просто проигнорируйте это письмо.</p>
        ';

        $mail->AltBody = "Для подтверждения электронной почты перейдите по ссылке: {$url}";

        $mail->send();
    }
}