/**
 * @breachbell/node — layer 4 (server wrapper) for Node, Bun, Deno and edge runtimes.
 *
 * Use with a SECRET key (`bb_sec_…`) kept in server environment variables. It reports:
 *  - every request (method, path, status, whether auth was present) for brute-force, scraping, injection and rate detections;
 *  - a heartbeat every 60 seconds so BreachBell notices if the wrapper is removed;
 *  - auth, data and role events you choose to report.
 *
 * Two ways in:
 *  - `expressMiddleware()` for Express / Connect / Fastify-with-middie style `(req, res, next)` servers;
 *  - `wrapFetchHandler(handler)` for `(Request) => Response` handlers (Next.js route handlers, Supabase Edge Functions,
 *    Cloudflare Workers, Deno, Bun, Hono).
 * It never reads request or response bodies, and never delays or fails the customer's request.
 */
import {
  Transport,
  fingerprintKey,
  type Actor,
  type BreachBellError,
  type BreachBellEvent,
  type EventType,
} from "@breachbell/core";

export interface NodeOptions {
  /** Defaults to process.env.BREACHBELL_KEY. */
  key?: string;
  /** Defaults to process.env.BREACHBELL_ENDPOINT, then BreachBell's hosted endpoint. */
  endpoint?: string;
  /** Name for this component in coverage, e.g. "api" or "send-invoice". Default "server". */
  component?: string;
  /** Paths never reported (exact or prefix match ending in *). Default: common health-check paths. */
  ignorePaths?: string[];
  /** Report successful requests for static assets (.js, .css, images, fonts). Default false. Errors are always reported. */
  includeStatic?: boolean;
  /** Heartbeat interval. Default 60 s. Set 0 to disable the timer (serverless uses per-invocation heartbeats instead). */
  heartbeatMs?: number;
  /** Serverless mode: no timers, flush at the end of each wrapped invocation. Default: auto-detected. */
  serverless?: boolean;
  onError?: (e: BreachBellError) => void;
  fetch?: typeof fetch;
}

const STATIC_RE = /\.(js|mjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm)$/i;
/** Longest a serverless invocation waits for events to send when no `waitUntil` is available. */
const FLUSH_WAIT_CAP_MS = 1500;
const DEFAULT_IGNORE = ["/health", "/healthz", "/ready", "/readyz", "/live", "/livez", "/favicon.ico"];
const SENSITIVE_QUERY_RE = /^(.*(token|key|secret|pass(word)?|auth|sig(nature)?|code|session).*)$/i;
const SESSION_COOKIE_RE = /(^|;\s*)([^=;]*(session|sess|auth|token|sid|jwt)[^=;]*)=/i;

function env(name: string): string | undefined {
  const p = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  if (p?.env?.[name]) return p.env[name];
  const d = (globalThis as { Deno?: { env?: { get(n: string): string | undefined } } }).Deno;
  try {
    return d?.env?.get(name);
  } catch {
    return undefined;
  }
}

function detectServerless(): boolean {
  return Boolean(
    env("AWS_LAMBDA_FUNCTION_NAME") ||
      env("VERCEL") ||
      env("NETLIFY") ||
      (env("SUPABASE_URL") && (globalThis as { Deno?: unknown }).Deno) ||
      env("K_SERVICE"),
  );
}

/** Path plus query with sensitive parameter values masked. */
export function safeUrl(pathAndQuery: string): string {
  const q = pathAndQuery.indexOf("?");
  if (q === -1) return safeDecode(pathAndQuery);
  const path = pathAndQuery.slice(0, q);
  const params = new URLSearchParams(pathAndQuery.slice(q + 1));
  const out: string[] = [];
  for (const [k, v] of params) out.push(`${k}=${SENSITIVE_QUERY_RE.test(k) ? "[redacted]" : v}`);
  return safeDecode(`${path}?${out.join("&")}`).slice(0, 1000);
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

type HeaderGetter = (name: string) => string | undefined;

export function clientIp(get: HeaderGetter, socketIp?: string): string | undefined {
  const cf = get("cf-connecting-ip");
  if (cf) return cf.trim();
  const xff = get("x-forwarded-for");
  if (xff) return xff.split(",")[0]?.trim();
  const real = get("x-real-ip");
  if (real) return real.trim();
  return socketIp?.replace(/^::ffff:/, "");
}

export function clientCountry(get: HeaderGetter): string | undefined {
  const c = get("cf-ipcountry") ?? get("x-vercel-ip-country") ?? get("x-country-code");
  return c && /^[A-Za-z]{2}$/.test(c) ? c.toUpperCase() : undefined;
}

export function authPresent(get: HeaderGetter): boolean {
  if (get("authorization")) return true;
  if (get("apikey") || get("x-api-key")) return true;
  const cookie = get("cookie");
  return Boolean(cookie && SESSION_COOKIE_RE.test(cookie));
}

export class BreachBell {
  private readonly transport: Transport;
  private readonly component: string;
  private readonly ignore: string[];
  private readonly includeStatic: boolean;
  private readonly serverless: boolean;
  private readonly heartbeatMs: number;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private lastHeartbeat = 0;

  constructor(opts: NodeOptions = {}) {
    this.serverless = opts.serverless ?? detectServerless();
    this.component = opts.component ?? "server";
    this.ignore = opts.ignorePaths ?? DEFAULT_IGNORE;
    this.includeStatic = opts.includeStatic ?? false;
    this.heartbeatMs = opts.heartbeatMs ?? 60_000;
    this.transport = new Transport({
      key: opts.key ?? env("BREACHBELL_KEY") ?? "",
      endpoint: opts.endpoint ?? env("BREACHBELL_ENDPOINT"),
      onError: opts.onError,
      fetch: opts.fetch,
      manualFlush: this.serverless,
    });
    if (!this.transport.isEnabled) return;
    this.heartbeat();
    if (!this.serverless && this.heartbeatMs > 0) {
      this.heartbeatTimer = setInterval(() => this.heartbeat(), this.heartbeatMs);
      (this.heartbeatTimer as { unref?: () => void }).unref?.();
    }
  }

  get enabled(): boolean {
    return this.transport.isEnabled;
  }

  private heartbeat(): void {
    const now = Date.now();
    if (now - this.lastHeartbeat < Math.max(this.heartbeatMs, 1000) - 500) return;
    this.lastHeartbeat = now;
    this.transport.enqueue({ layer: 4, type: "heartbeat", details: { component: this.component } });
  }

  private shouldSkip(path: string, status: number): boolean {
    for (const p of this.ignore) {
      if (p.endsWith("*") ? path.startsWith(p.slice(0, -1)) : path === p) return true;
    }
    if (!this.includeStatic && status < 400 && STATIC_RE.test(path)) return true;
    return false;
  }

  /** Report a finished request. Usually called for you by the middleware or wrapper. */
  request(r: { method: string; pathAndQuery: string; status: number; get: HeaderGetter; socketIp?: string; userId?: string }): void {
    const path = r.pathAndQuery.split("?")[0] ?? "/";
    if (this.shouldSkip(path, r.status)) return;
    if (this.serverless) this.heartbeat();
    const actor: Actor = {};
    const ip = clientIp(r.get, r.socketIp);
    if (ip) actor.ip = ip;
    const country = clientCountry(r.get);
    if (country) actor.country = country;
    if (r.userId) actor.userId = r.userId;
    const ua = r.get("user-agent");
    if (ua) actor.device = ua.slice(0, 200);
    this.transport.enqueue({
      layer: 4,
      type: "request",
      actor,
      details: {
        method: r.method.toUpperCase(),
        path: safeDecode(path).slice(0, 500),
        url: safeUrl(r.pathAndQuery),
        status: r.status,
        authPresent: authPresent(r.get),
      },
    });
  }

  /** Report any supported event from server code. Never throws. */
  track(type: EventType, details?: Record<string, unknown>, actor?: Actor): void {
    const event: BreachBellEvent = { layer: 4, type, details };
    if (actor) event.actor = actor;
    this.transport.enqueue(event);
  }

  readonly auth = {
    loginFailed: (actor: Actor, email?: string) => this.track("auth.login_failed", email ? { email } : undefined, actor),
    loginSucceeded: (actor: Actor, email?: string) => this.track("auth.login_succeeded", email ? { email } : undefined, actor),
    signup: (actor: Actor, email?: string) => this.track("auth.signup", email ? { email } : undefined, actor),
    emailChanged: (actor: Actor) => this.track("auth.email_changed", undefined, actor),
    passwordReset: (actor: Actor) => this.track("auth.password_reset", undefined, actor),
    roleChanged: (actor: Actor, change: { targetUserId: string; newRole: string; oldRole?: string; elevated: boolean }) =>
      this.track("auth.role_changed", change, actor),
  };

  readonly data = {
    /** Pass the API key in use (e.g. from the request) and it is reduced to a short fingerprint here. */
    read: async (actor: Actor, d: { table: string; rows: number; apiKey?: string; crossUser?: boolean }) => {
      const details: Record<string, unknown> = { table: d.table, rows: d.rows };
      if (d.crossUser !== undefined) details.crossUser = d.crossUser;
      if (d.apiKey) details.key = await fingerprintKey(d.apiKey).catch(() => undefined);
      this.track("data.read", details, actor);
    },
    write: (actor: Actor, d: { table: string; rows: number }) => this.track("data.write", d, actor),
    delete: (actor: Actor, d: { table: string; rows: number }) => this.track("data.delete", d, actor),
    export: (actor: Actor, d: { rows: number; format?: string }) => this.track("data.export", d, actor),
  };

  /** Express / Connect middleware. Records the request when the response finishes. */
  expressMiddleware() {
    return (req: ExpressLikeRequest, res: ExpressLikeResponse, next: (err?: unknown) => void): void => {
      try {
        res.on("finish", () => {
          try {
            this.request({
              method: req.method ?? "GET",
              pathAndQuery: req.originalUrl ?? req.url ?? "/",
              status: res.statusCode ?? 0,
              get: (n) => {
                const v = req.headers?.[n];
                return Array.isArray(v) ? v.join(", ") : v;
              },
              socketIp: req.socket?.remoteAddress,
              userId: req.user?.id != null ? String(req.user.id) : undefined,
            });
          } catch {
            // never affect the response
          }
        });
      } catch {
        // never affect the request
      }
      next();
    };
  }

  /**
   * Wrap a `(Request) => Response` handler. In serverless runtimes pass `waitUntil` (e.g. `ctx.waitUntil` on
   * Cloudflare, `EdgeRuntime.waitUntil` on Supabase) so events are flushed after the response is returned.
   */
  wrapFetchHandler<C extends unknown[]>(
    handler: (req: Request, ...rest: C) => Response | Promise<Response>,
    opts: { waitUntil?: (p: Promise<unknown>) => void; userId?: (req: Request) => string | undefined } = {},
  ): (req: Request, ...rest: C) => Promise<Response> {
    return async (req: Request, ...rest: C) => {
      let res: Response | undefined;
      let thrown: unknown;
      try {
        res = await handler(req, ...rest);
      } catch (e) {
        thrown = e;
      }
      try {
        const u = new URL(req.url);
        this.request({
          method: req.method,
          pathAndQuery: `${u.pathname}${u.search}`,
          status: res ? res.status : 500,
          get: (n) => req.headers.get(n) ?? undefined,
          userId: opts.userId?.(req),
        });
        if (this.serverless) {
          const p = this.transport.flush();
          if (opts.waitUntil) opts.waitUntil(p);
          // Without waitUntil the runtime may stop as soon as we return, so wait, but never more than
          // FLUSH_WAIT_CAP_MS: a slow or unreachable BreachBell must not slow the customer's function.
          else await Promise.race([p, new Promise<void>((r) => setTimeout(r, FLUSH_WAIT_CAP_MS))]);
        }
      } catch {
        // never affect the response
      }
      if (thrown !== undefined) throw thrown;
      return res as Response;
    };
  }

  flush(): Promise<void> {
    return this.transport.flush();
  }

  async shutdown(): Promise<void> {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = null;
    await this.transport.close();
  }
}

export interface ExpressLikeRequest {
  method?: string;
  url?: string;
  originalUrl?: string;
  headers?: Record<string, string | string[] | undefined>;
  socket?: { remoteAddress?: string };
  user?: { id?: string | number };
}

export interface ExpressLikeResponse {
  statusCode?: number;
  on(event: "finish", cb: () => void): unknown;
}

let shared: BreachBell | null = null;

/** One shared instance per process, configured from environment variables by default. */
export function breachbell(opts?: NodeOptions): BreachBell {
  if (!shared) shared = new BreachBell(opts);
  return shared;
}

export type { Actor, BreachBellError, EventType } from "@breachbell/core";
