/**
 * @breachbell/core — event types and the batching transport shared by every BreachBell SDK.
 *
 * Rules this module never breaks:
 *  - It never throws into the host application. Every failure goes to `onError` (if given) and is swallowed.
 *  - It never blocks the host: events are queued and sent in the background.
 *  - It never sends secrets: well-known sensitive keys are stripped from `details` before sending.
 */

export const DEFAULT_ENDPOINT = "https://breachbell.dev/api/public/ingest/v1/events";
export const SDK_VERSION = "0.1.0";

export type Layer = 3 | 4 | 5;

export type EventType =
  | "auth.login_failed"
  | "auth.login_succeeded"
  | "auth.role_changed"
  | "auth.signup"
  | "auth.email_changed"
  | "auth.password_reset"
  | "data.read"
  | "data.write"
  | "data.delete"
  | "data.export"
  | "config.changed"
  | "schema.changed"
  | "request"
  | "csp.violation"
  | "key.used"
  | "usage.spend"
  | "heartbeat"
  | "custom";

export interface Actor {
  userId?: string;
  ip?: string;
  country?: string;
  device?: string;
  isAdmin?: boolean;
}

export interface BreachBellEvent {
  id?: string;
  layer: Layer;
  type: EventType;
  /** ISO 8601 with timezone. Filled in automatically when omitted. */
  at?: string;
  actor?: Actor;
  details?: Record<string, unknown>;
}

/** An event as it goes on the wire: id and timestamp always present. */
export interface WireEvent extends BreachBellEvent {
  id: string;
  at: string;
}

export interface TransportOptions {
  /** Ingest key: `bb_pub_…` (browser, layer 3 only) or `bb_sec_…` (server). */
  key: string;
  /** Full URL of the ingest endpoint. Defaults to BreachBell's hosted endpoint. */
  endpoint?: string;
  /** How often queued events are sent. Default 5000 ms. */
  flushIntervalMs?: number;
  /** Send as soon as this many events are queued. Default 100. */
  maxBatch?: number;
  /** Most events kept in memory while the endpoint is unreachable; the oldest are dropped first. Default 5000. */
  maxQueue?: number;
  /** Injected fetch (tests, old runtimes). Defaults to the global fetch. */
  fetch?: typeof fetch;
  /** Called with any problem. Never required; the SDK stays silent without it. */
  onError?: (error: BreachBellError) => void;
  /** Clock override for tests. */
  now?: () => number;
  /** Disable the interval timer (useful for serverless, where you call flush() yourself). */
  manualFlush?: boolean;
  /** Request timeout for one send. Default 10000 ms. */
  timeoutMs?: number;
}

export class BreachBellError extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly detail?: unknown,
  ) {
    super(message);
    this.name = "BreachBellError";
  }
}

const KEY_RE = /^bb_(pub|sec)_[0-9a-f]{32}$/;
const MAX_EVENTS_PER_REQUEST = 500;
const MAX_EVENT_BYTES = 8192;
const MAX_BACKOFF_MS = 60_000;

/** Keys that must never leave the customer's app, matched case-insensitively anywhere in `details`. */
const SENSITIVE_KEY_RE =
  /(pass(word|wd)?|secret|token|api[-_]?key|authorization|cookie|session|credit|card[-_]?number|cvv|ssn|private[-_]?key)/i;

export function keyKind(key: string): "pub" | "sec" | null {
  const m = KEY_RE.exec(key);
  return m ? (m[1] as "pub" | "sec") : null;
}

/** Removes sensitive keys (recursively, max depth 4) and truncates very long strings. */
export function sanitizeDetails(details: unknown, depth = 0): unknown {
  if (details === null || details === undefined) return details;
  if (typeof details === "string") return details.length > 2000 ? `${details.slice(0, 2000)}…` : details;
  if (typeof details !== "object") return details;
  if (depth >= 4) return "[truncated]";
  if (Array.isArray(details)) return details.slice(0, 50).map((v) => sanitizeDetails(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(details as Record<string, unknown>)) {
    // `key` is allowed only as a short fingerprint (data.read / key.used); anything key-like and long is dropped.
    if (k === "key") {
      if (typeof v === "string" && v.length <= 16) out[k] = v;
      continue;
    }
    if (SENSITIVE_KEY_RE.test(k)) continue;
    out[k] = sanitizeDetails(v, depth + 1);
  }
  return out;
}

export function randomId(): string {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (c && typeof c.randomUUID === "function") return c.randomUUID();
  let s = "";
  for (let i = 0; i < 32; i++) s += Math.floor(Math.random() * 16).toString(16);
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-4${s.slice(13, 16)}-a${s.slice(17, 20)}-${s.slice(20, 32)}`;
}

/** Short, non-reversible fingerprint of an API key for `data.read` / `key.used` details. */
export async function fingerprintKey(apiKey: string): Promise<string> {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (c?.subtle) {
    const buf = await c.subtle.digest("SHA-256", new TextEncoder().encode(apiKey));
    return Array.from(new Uint8Array(buf).slice(0, 6), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  // Fallback: FNV-1a, still never reveals the key.
  let h = 0x811c9dc5;
  for (let i = 0; i < apiKey.length; i++) {
    h ^= apiKey.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

interface Queued {
  event: WireEvent;
}

/**
 * Batching, retrying transport. Safe to call from request handlers: `enqueue` is synchronous and cheap.
 */
export class Transport {
  private readonly key: string;
  private readonly kind: "pub" | "sec" | null;
  private readonly endpoint: string;
  private readonly flushIntervalMs: number;
  private readonly maxBatch: number;
  private readonly maxQueue: number;
  private readonly fetchImpl: typeof fetch | undefined;
  private readonly onError?: (e: BreachBellError) => void;
  private readonly now: () => number;
  private readonly timeoutMs: number;

  private queue: Queued[] = [];
  private timer: ReturnType<typeof setInterval> | null = null;
  private inFlight: Promise<void> | null = null;
  private attempt = 0;
  private blockedUntil = 0;
  private closed = false;
  /** Set after a 401: the key is wrong or revoked, so stop sending until restart. */
  private disabled = false;

  constructor(opts: TransportOptions) {
    this.key = opts.key;
    this.kind = keyKind(opts.key);
    this.endpoint = opts.endpoint ?? DEFAULT_ENDPOINT;
    this.flushIntervalMs = opts.flushIntervalMs ?? 5000;
    this.maxBatch = Math.min(opts.maxBatch ?? 100, MAX_EVENTS_PER_REQUEST);
    this.maxQueue = opts.maxQueue ?? 5000;
    this.fetchImpl = opts.fetch ?? (globalThis.fetch ? globalThis.fetch.bind(globalThis) : undefined);
    this.onError = opts.onError;
    this.now = opts.now ?? (() => Date.now());
    this.timeoutMs = opts.timeoutMs ?? 10_000;

    if (!this.kind) {
      this.disabled = true;
      this.report(new BreachBellError("BreachBell: the ingest key is missing or malformed; events will not be sent.", "invalid_key"));
      return;
    }
    if (!this.fetchImpl) {
      this.disabled = true;
      this.report(new BreachBellError("BreachBell: no fetch implementation available.", "no_fetch"));
      return;
    }
    if (!opts.manualFlush) {
      this.timer = setInterval(() => void this.flush(), this.flushIntervalMs);
      // Never keep a Node process alive just for us.
      (this.timer as { unref?: () => void }).unref?.();
    }
  }

  get isEnabled(): boolean {
    return !this.disabled && !this.closed;
  }

  get queued(): number {
    return this.queue.length;
  }

  /** Queue an event. Never throws. */
  enqueue(event: BreachBellEvent): void {
    try {
      if (this.disabled || this.closed) return;
      if (this.kind === "pub" && event.layer !== 3) {
        this.report(new BreachBellError("BreachBell: a public key can only send layer 3 (browser) events.", "layer_not_allowed"));
        return;
      }
      const wire: WireEvent = {
        ...event,
        id: event.id ?? randomId(),
        at: event.at ?? new Date(this.now()).toISOString(),
      };
      if (wire.details) wire.details = sanitizeDetails(wire.details) as Record<string, unknown>;
      if (JSON.stringify(wire).length > MAX_EVENT_BYTES) {
        this.report(new BreachBellError("BreachBell: event dropped because it is larger than 8 KB.", "event_too_large"));
        return;
      }
      this.queue.push({ event: wire });
      if (this.queue.length > this.maxQueue) {
        this.queue.splice(0, this.queue.length - this.maxQueue);
        this.report(new BreachBellError("BreachBell: queue full, oldest events dropped.", "queue_overflow"));
      }
      if (this.queue.length >= this.maxBatch) void this.flush();
    } catch (e) {
      this.report(new BreachBellError("BreachBell: failed to queue event.", "enqueue_failed", e));
    }
  }

  /** Send everything that is queued (respecting backoff). Resolves when done; never rejects. */
  flush(): Promise<void> {
    if (this.inFlight) return this.inFlight;
    this.inFlight = this.drain().finally(() => {
      this.inFlight = null;
    });
    return this.inFlight;
  }

  /** Flush and stop the timer. */
  async close(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await this.flush();
    this.closed = true;
  }

  private async drain(): Promise<void> {
    while (this.queue.length > 0 && !this.disabled) {
      if (this.now() < this.blockedUntil) return;
      const batch = this.queue.slice(0, MAX_EVENTS_PER_REQUEST);
      const outcome = await this.send(batch.map((q) => q.event));
      if (outcome === "sent" || outcome === "drop") {
        this.queue.splice(0, batch.length);
        this.attempt = 0;
        continue;
      }
      // Retryable: keep the batch (same ids) and back off.
      this.attempt += 1;
      const backoff = Math.min(MAX_BACKOFF_MS, 1000 * 2 ** (this.attempt - 1));
      const wait = typeof outcome === "number" ? Math.max(outcome * 1000, backoff) : backoff;
      this.blockedUntil = this.now() + wait;
      return;
    }
  }

  /** Returns "sent", "drop" (permanent failure) or "retry"/a Retry-After value in seconds. */
  private async send(events: WireEvent[]): Promise<"sent" | "drop" | "retry" | number> {
    const fetchImpl = this.fetchImpl;
    if (!fetchImpl) return "drop";
    let controller: AbortController | undefined;
    let timeout: ReturnType<typeof setTimeout> | undefined;
    try {
      if (typeof AbortController !== "undefined") {
        controller = new AbortController();
        timeout = setTimeout(() => controller?.abort(), this.timeoutMs);
        (timeout as { unref?: () => void }).unref?.();
      }
      const res = await fetchImpl(this.endpoint, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.key}`,
          "x-breachbell-sdk": SDK_VERSION,
        },
        body: JSON.stringify({ events }),
        keepalive: true,
        signal: controller?.signal,
      });
      if (res.status === 202) {
        const body = (await res.json().catch(() => null)) as { rejected?: unknown[] } | null;
        if (body?.rejected && body.rejected.length > 0) {
          this.report(new BreachBellError(`BreachBell: ${body.rejected.length} event(s) rejected.`, "events_rejected", body.rejected));
        }
        return "sent";
      }
      if (res.status === 401) {
        this.disabled = true;
        this.report(new BreachBellError("BreachBell: ingest key unknown or revoked; sending stopped.", "unauthorized"));
        return "drop";
      }
      if (res.status === 429 || res.status === 503 || res.status >= 500) {
        const ra = Number(res.headers.get("retry-after"));
        return Number.isFinite(ra) && ra > 0 ? ra : "retry";
      }
      if (res.status === 413) {
        // Our batches stay well under the limits, so this only happens with abnormal events: drop them.
        this.report(new BreachBellError("BreachBell: batch too large, events dropped.", "batch_too_large"));
        return "drop";
      }
      this.report(new BreachBellError(`BreachBell: ingest refused the batch (${res.status}).`, "rejected", res.status));
      return "drop";
    } catch (e) {
      this.report(new BreachBellError("BreachBell: could not reach the ingest endpoint.", "network", e));
      return "retry";
    } finally {
      if (timeout) clearTimeout(timeout);
    }
  }

  private report(e: BreachBellError): void {
    try {
      this.onError?.(e);
    } catch {
      // A faulty onError must never break the host app.
    }
  }
}
