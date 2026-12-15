<?php

// Dependency-free test runner: php php/tests/run.php
declare(strict_types=1);

require __DIR__ . '/../src/BreachBell.php';

use BreachBell\BreachBell;

$failures = 0;
$count = 0;
function check(string $name, bool $ok): void
{
    global $failures, $count;
    $count++;
    if ($ok) {
        echo "  ✓ {$name}\n";
    } else {
        $failures++;
        echo "  ✗ {$name}\n";
    }
}

$key = 'bb_sec_' . str_repeat('e', 32);

echo "BreachBell PHP\n";

// Invalid key → disabled, reported once.
$errors = [];
$bb = new BreachBell('nope', ['on_error' => function ($c) use (&$errors) { $errors[] = $c; }]);
$bb->track('heartbeat');
check('a malformed key disables sending', !$bb->isEnabled() && $bb->pending() === [] && $errors === ['invalid_key']);

// Request recording + redaction.
$sent = [];
$bb = new BreachBell($key, ['sender' => function (string $json) use (&$sent) { $sent[] = json_decode($json, true); return 202; }]);
$bb->recordRequest([
    'REQUEST_METHOD' => 'post',
    'REQUEST_URI' => '/login.php?redirect=%2Fhome&token=abc123',
    'HTTP_X_FORWARDED_FOR' => '203.0.113.9, 10.0.0.1',
    'HTTP_USER_AGENT' => 'curl/8',
    'HTTP_COOKIE' => 'theme=dark; PHPSESSID=xyz',
], 401);
$bb->flush();
$e = $sent[0]['events'][0] ?? [];
check('records method, path, status and IP', ($e['details']['method'] ?? '') === 'POST' && ($e['details']['path'] ?? '') === '/login.php' && ($e['details']['status'] ?? 0) === 401 && ($e['actor']['ip'] ?? '') === '203.0.113.9');
check('masks sensitive query values', ($e['details']['url'] ?? '') === '/login.php?redirect=/home&token=[redacted]');
check('detects a session cookie without sending it', ($e['details']['authPresent'] ?? false) === true && strpos(json_encode($sent), 'xyz') === false);

// Static assets and health checks skipped, static errors kept.
$sent = [];
$bb = new BreachBell($key, ['sender' => function (string $json) use (&$sent) { $sent[] = json_decode($json, true); return 202; }]);
$bb->recordRequest(['REQUEST_URI' => '/health'], 200);
$bb->recordRequest(['REQUEST_URI' => '/style.css'], 200);
$bb->recordRequest(['REQUEST_URI' => '/.env'], 404);
$bb->flush();
$paths = array_map(function ($e) { return $e['details']['path']; }, $sent[0]['events'] ?? []);
check('skips health checks and static assets, keeps probes', $paths === ['/.env']);

// Sanitising details.
$clean = BreachBell::sanitize(['table' => 'users', 'password' => 'x', 'nested' => ['api_key' => 'y', 'ok' => 1], 'key' => 'abcdef123456']);
check('strips sensitive keys and keeps short fingerprints', $clean === ['table' => 'users', 'nested' => ['ok' => 1], 'key' => 'abcdef123456']);

// dataRead fingerprints keys.
$sent = [];
$bb = new BreachBell($key, ['sender' => function (string $json) use (&$sent) { $sent[] = $json; return 202; }]);
$bb->dataRead(['ip' => '203.0.113.9'], 'customers', 18000, 'super-secret-key-value');
$bb->flush();
check('dataRead never sends the raw API key', strpos($sent[0] ?? '', 'super-secret') === false && strpos($sent[0] ?? '', '"key":"') !== false);

// 401 stops sending; retryable errors retry once then give up.
$calls = 0;
$bb = new BreachBell($key, ['sender' => function () use (&$calls) { $calls++; return 401; }]);
$bb->track('heartbeat');
$bb->flush();
$bb->track('heartbeat');
$bb->flush();
check('401 disables further sending', $calls === 1 && !$bb->isEnabled());

$calls = 0;
$bb = new BreachBell($key, ['sender' => function () use (&$calls) { $calls++; return 503; }]);
$bb->track('heartbeat');
$bb->flush();
check('503 is retried once, then dropped quietly', $calls === 2 && $bb->pending() === []);

// A throwing on_error never escapes.
$threw = false;
try {
    new BreachBell('bad', ['on_error' => function () { throw new RuntimeException('boom'); }]);
} catch (\Throwable $t) {
    $threw = true;
}
check('a faulty on_error callback never breaks the app', !$threw);

echo "\n{$count} checks, {$failures} failed\n";
exit($failures > 0 ? 1 : 0);
