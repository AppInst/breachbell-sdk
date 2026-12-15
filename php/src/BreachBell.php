<?php

declare(strict_types=1);

namespace BreachBell;

/**
 * BreachBell server wrapper (layer 4) for PHP 7.4+.
 *
 * Add near the top of your front controller (index.php, or a file every request includes):
 *
 *     require __DIR__ . '/vendor/autoload.php';
 *     \BreachBell\BreachBell::init(getenv('BREACHBELL_KEY'), ['component' => 'web']);
 *
 * It records each request (method, path, status, client IP, whether auth was present) when the request ends,
 * sends a heartbeat at most once a minute, and sends everything after the response has gone to the visitor
 * (via fastcgi_finish_request when available). It never reads request bodies and never throws into your app.
 */
final class BreachBell
{
    public const VERSION = '0.1.0';
    public const DEFAULT_ENDPOINT = 'https://breachbell.dev/api/public/ingest/v1/events';

    private const KEY_RE = '/^bb_sec_[0-9a-f]{32}$/';
    private const STATIC_RE = '/\.(js|mjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm)$/i';
    private const SENSITIVE_KEY_RE = '/(pass(word|wd)?|secret|token|api[-_]?key|authorization|cookie|session|credit|card[-_]?number|cvv|ssn|private[-_]?key)/i';
    private const SENSITIVE_QUERY_RE = '/(token|key|secret|pass(word)?|auth|sig(nature)?|code|session)/i';
    private const SESSION_COOKIE_RE = '/(session|sess|auth|token|sid|jwt|PHPSESSID)/i';

    /** @var self|null */
    private static $instance = null;

    /** @var string */
    private $key;
    /** @var string */
    private $endpoint;
    /** @var string */
    private $component;
    /** @var string[] */
    private $ignorePaths;
    /** @var bool */
    private $includeStatic;
    /** @var float */
    private $timeout;
    /** @var callable|null */
    private $onError;
    /** @var array<int, array<string, mixed>> */
    private $events = [];
    /** @var bool */
    private $enabled = true;
    /** @var callable|null  test hook: fn(string $json): int status */
    private $sender;

    /**
     * @param array{endpoint?:string,component?:string,ignore_paths?:string[],include_static?:bool,timeout?:float,on_error?:callable,auto_request?:bool,sender?:callable} $options
     */
    public static function init(?string $key, array $options = []): self
    {
        if (self::$instance === null) {
            self::$instance = new self((string) $key, $options);
            if (($options['auto_request'] ?? true) && PHP_SAPI !== 'cli') {
                register_shutdown_function([self::$instance, 'finishRequest']);
            }
        }
        return self::$instance;
    }

    public static function instance(): ?self
    {
        return self::$instance;
    }

    /** @internal for tests */
    public static function reset(): void
    {
        self::$instance = null;
    }

    /** @param array<string, mixed> $options */
    public function __construct(string $key, array $options = [])
    {
        $this->key = $key;
        $this->endpoint = (string) ($options['endpoint'] ?? (getenv('BREACHBELL_ENDPOINT') ?: self::DEFAULT_ENDPOINT));
        $this->component = (string) ($options['component'] ?? 'server');
        $this->ignorePaths = $options['ignore_paths'] ?? ['/health', '/healthz', '/ready', '/favicon.ico'];
        $this->includeStatic = (bool) ($options['include_static'] ?? false);
        $this->timeout = (float) ($options['timeout'] ?? 2.0);
        $this->onError = $options['on_error'] ?? null;
        $this->sender = $options['sender'] ?? null;

        if (!preg_match(self::KEY_RE, $this->key)) {
            $this->enabled = false;
            $this->report('invalid_key', 'BreachBell: BREACHBELL_KEY is missing or not a secret key (bb_sec_…); events will not be sent.');
        }
    }

    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    /**
     * Queue any supported event (see docs/ingest-api.md). Never throws.
     *
     * @param array<string, mixed>|null $details
     * @param array<string, mixed>|null $actor
     */
    public function track(string $type, ?array $details = null, ?array $actor = null, int $layer = 4): void
    {
        if (!$this->enabled) {
            return;
        }
        try {
            $event = [
                'id' => self::uuid(),
                'layer' => $layer,
                'type' => $type,
                'at' => gmdate('Y-m-d\TH:i:s\Z'),
            ];
            if ($actor) {
                $event['actor'] = $actor;
            }
            if ($details) {
                $event['details'] = self::sanitize($details);
            }
            $json = json_encode($event);
            if ($json === false || strlen($json) > 8192) {
                $this->report('event_too_large', 'BreachBell: event dropped (over 8 KB or not encodable).');
                return;
            }
            $this->events[] = $event;
            if (count($this->events) >= 500) {
                $this->flush();
            }
        } catch (\Throwable $e) {
            $this->report('enqueue_failed', $e->getMessage());
        }
    }

    // ── Convenience helpers ───────────────────────────────────────────────

    /** @param array<string, mixed> $actor */
    public function loginFailed(array $actor, ?string $email = null): void
    {
        $this->track('auth.login_failed', $email ? ['email' => $email] : null, $actor);
    }

    /** @param array<string, mixed> $actor */
    public function loginSucceeded(array $actor, ?string $email = null): void
    {
        $this->track('auth.login_succeeded', $email ? ['email' => $email] : null, $actor);
    }

    /** @param array<string, mixed> $actor */
    public function roleChanged(array $actor, string $targetUserId, string $newRole, bool $elevated, ?string $oldRole = null): void
    {
        $d = ['targetUserId' => $targetUserId, 'newRole' => $newRole, 'elevated' => $elevated];
        if ($oldRole !== null) {
            $d['oldRole'] = $oldRole;
        }
        $this->track('auth.role_changed', $d, $actor);
    }

    /** @param array<string, mixed> $actor */
    public function dataRead(array $actor, string $table, int $rows, ?string $apiKey = null): void
    {
        $d = ['table' => $table, 'rows' => $rows];
        if ($apiKey !== null) {
            $d['key'] = substr(hash('sha256', $apiKey), 0, 12);
        }
        $this->track('data.read', $d, $actor);
    }

    /** @param array<string, mixed> $actor */
    public function dataExport(array $actor, int $rows, ?string $format = null): void
    {
        $this->track('data.export', array_filter(['rows' => $rows, 'format' => $format], static function ($v) {
            return $v !== null;
        }), $actor);
    }

    /** The actor for the current request: IP, country (when a proxy provides it) and user agent. */
    public static function currentActor(?string $userId = null, ?bool $isAdmin = null): array
    {
        $actor = [];
        $ip = self::clientIp($_SERVER);
        if ($ip !== null) {
            $actor['ip'] = $ip;
        }
        $country = $_SERVER['HTTP_CF_IPCOUNTRY'] ?? null;
        if (is_string($country) && preg_match('/^[A-Za-z]{2}$/', $country)) {
            $actor['country'] = strtoupper($country);
        }
        if (!empty($_SERVER['HTTP_USER_AGENT'])) {
            $actor['device'] = substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 200);
        }
        if ($userId !== null) {
            $actor['userId'] = $userId;
        }
        if ($isAdmin !== null) {
            $actor['isAdmin'] = $isAdmin;
        }
        return $actor;
    }

    // ── Request lifecycle ─────────────────────────────────────────────────

    /** Called at shutdown: records this request, a heartbeat if due, then sends. */
    public function finishRequest(): void
    {
        if (!$this->enabled) {
            return;
        }
        try {
            $this->recordRequest($_SERVER, (int) (http_response_code() ?: 200));
            $this->heartbeatIfDue();
            // Send after the visitor already has their response.
            if (function_exists('fastcgi_finish_request')) {
                @fastcgi_finish_request();
            }
            $this->flush();
        } catch (\Throwable $e) {
            $this->report('shutdown_failed', $e->getMessage());
        }
    }

    /** @param array<string, mixed> $server */
    public function recordRequest(array $server, int $status): void
    {
        $uri = (string) ($server['REQUEST_URI'] ?? '/');
        $path = (string) (parse_url($uri, PHP_URL_PATH) ?? '/');
        foreach ($this->ignorePaths as $p) {
            if (substr($p, -1) === '*' ? strpos($path, substr($p, 0, -1)) === 0 : $path === $p) {
                return;
            }
        }
        if (!$this->includeStatic && $status < 400 && preg_match(self::STATIC_RE, $path)) {
            return;
        }
        $actor = [];
        $ip = self::clientIp($server);
        if ($ip !== null) {
            $actor['ip'] = $ip;
        }
        if (!empty($server['HTTP_USER_AGENT'])) {
            $actor['device'] = substr((string) $server['HTTP_USER_AGENT'], 0, 200);
        }
        $this->track('request', [
            'method' => strtoupper((string) ($server['REQUEST_METHOD'] ?? 'GET')),
            'path' => substr(rawurldecode($path), 0, 500),
            'url' => self::safeUrl($uri),
            'status' => $status,
            'authPresent' => self::authPresent($server),
        ], $actor ?: null);
    }

    public function heartbeatIfDue(): void
    {
        $file = rtrim(sys_get_temp_dir(), '/\\') . '/breachbell-hb-' . substr(hash('sha256', $this->key . $this->component), 0, 12);
        $last = @filemtime($file);
        if ($last !== false && time() - $last < 60) {
            return;
        }
        @touch($file);
        $this->track('heartbeat', ['component' => $this->component]);
    }

    /** Send queued events. Retries once on 429/503/network errors, then gives up quietly. */
    public function flush(): void
    {
        if (!$this->enabled || !$this->events) {
            return;
        }
        $batch = $this->events;
        $this->events = [];
        $json = json_encode(['events' => $batch]);
        if ($json === false) {
            return;
        }
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $status = $this->send($json);
            if ($status === 202) {
                return;
            }
            if ($status === 401) {
                $this->enabled = false;
                $this->report('unauthorized', 'BreachBell: ingest key unknown or revoked; sending stopped.');
                return;
            }
            if (!in_array($status, [0, 429, 500, 502, 503, 504], true)) {
                $this->report('rejected', "BreachBell: ingest refused the batch ({$status}).");
                return;
            }
            usleep(200000);
        }
        $this->report('network', 'BreachBell: could not deliver events.');
    }

    private function send(string $json): int
    {
        if ($this->sender !== null) {
            return (int) ($this->sender)($json);
        }
        if (!function_exists('curl_init')) {
            $this->report('no_curl', 'BreachBell: the curl extension is required.');
            return 400;
        }
        $ch = curl_init($this->endpoint);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $json,
            CURLOPT_HTTPHEADER => [
                'Content-Type: application/json',
                'Authorization: Bearer ' . $this->key,
                'X-BreachBell-SDK: php/' . self::VERSION,
            ],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_CONNECTTIMEOUT_MS => 1000,
        ]);
        curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $status;
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    /** @param array<string, mixed> $server */
    public static function clientIp(array $server): ?string
    {
        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'REMOTE_ADDR'] as $h) {
            if (!empty($server[$h])) {
                $ip = trim(explode(',', (string) $server[$h])[0]);
                return preg_replace('/^::ffff:/', '', $ip);
            }
        }
        return null;
    }

    /** @param array<string, mixed> $server */
    public static function authPresent(array $server): bool
    {
        if (!empty($server['HTTP_AUTHORIZATION']) || !empty($server['HTTP_X_API_KEY']) || !empty($server['PHP_AUTH_USER'])) {
            return true;
        }
        $cookie = (string) ($server['HTTP_COOKIE'] ?? '');
        foreach (explode(';', $cookie) as $part) {
            $name = trim(explode('=', $part, 2)[0]);
            if ($name !== '' && preg_match(self::SESSION_COOKIE_RE, $name)) {
                return true;
            }
        }
        return false;
    }

    public static function safeUrl(string $uri): string
    {
        $parts = explode('?', $uri, 2);
        $path = rawurldecode($parts[0]);
        if (!isset($parts[1]) || $parts[1] === '') {
            return substr($path, 0, 1000);
        }
        $out = [];
        foreach (explode('&', $parts[1]) as $pair) {
            $kv = explode('=', $pair, 2);
            $k = urldecode($kv[0]);
            $v = isset($kv[1]) ? urldecode($kv[1]) : '';
            $out[] = $k . '=' . (preg_match(self::SENSITIVE_QUERY_RE, $k) ? '[redacted]' : $v);
        }
        return substr($path . '?' . implode('&', $out), 0, 1000);
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    public static function sanitize($value, int $depth = 0)
    {
        if (is_string($value)) {
            return strlen($value) > 2000 ? substr($value, 0, 2000) . '…' : $value;
        }
        if (!is_array($value)) {
            return $value;
        }
        if ($depth >= 4) {
            return '[truncated]';
        }
        $out = [];
        foreach ($value as $k => $v) {
            if ($k === 'key') {
                if (is_string($v) && strlen($v) <= 16) {
                    $out[$k] = $v;
                }
                continue;
            }
            if (is_string($k) && preg_match(self::SENSITIVE_KEY_RE, $k)) {
                continue;
            }
            $out[$k] = self::sanitize($v, $depth + 1);
        }
        return $out;
    }

    private static function uuid(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }

    private function report(string $code, string $message): void
    {
        if ($this->onError === null) {
            return;
        }
        try {
            ($this->onError)($code, $message);
        } catch (\Throwable $e) {
            // never break the host app
        }
    }

    /** @internal for tests */
    public function pending(): array
    {
        return $this->events;
    }
}
