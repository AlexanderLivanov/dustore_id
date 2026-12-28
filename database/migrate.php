<?php

require_once __DIR__ . '/../vendor/autoload.php';

use App\Core\Database;

$pdo = Database::connection();

$baseline = in_array('--baseline', $argv, true);

$files = glob(__DIR__ . '/migrations/*.sql');
sort($files, SORT_STRING);

$applied = $pdo->query("SELECT version FROM schema_migrations")
    ->fetchAll(PDO::FETCH_COLUMN);

if ($baseline) {
    $version = '001_initial_schema.sql';

    if (!in_array($version, $applied, true)) {
        $pdo->prepare("INSERT INTO schema_migrations (version) VALUES (?)")
            ->execute([$version]);
        echo "Baseline registered: {$version}\n";
    }

    exit(0);
}

foreach ($files as $file) {
    $version = basename($file);

    if (in_array($version, $applied, true)) {
        continue;
    }

    $sql = file_get_contents($file);

    if ($sql === false || trim($sql) === '') {
        throw new RuntimeException("Migration is empty or unreadable: {$version}");
    }

    echo "Applying {$version}...\n";

    $pdo->exec($sql);

    $pdo->prepare("INSERT INTO schema_migrations (version) VALUES (?)")
        ->execute([$version]);

    echo "Applied {$version}\n";
}

echo "Migrations complete.\n";