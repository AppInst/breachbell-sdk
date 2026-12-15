/**
 * @breachbell/browser — layer 3 (front-end snippet).
 *
 * Use with a PUBLIC key (`bb_pub_…`) only. It reports:
 *  - a heartbeat (sampled: at most once per browser every 10 minutes) so BreachBell notices if the snippet is removed;
 *  - Content-Security-Policy violations (injected or unexpected scripts);
 *  - auth events you choose to report (failed/successful logins, sign-ups, email changes, password resets).
 *
 * It never reads form fields, cookies or page content.
 */
import { Transport, type Actor, type BreachBellError, type EventType } from "@breachbell/core";

export interface BrowserOptions {
  key: string;
  endpoint?: string;
  /** Report CSP violations. Default true. */
  csp?: boolean;
  /** Minimum gap between heartbeats from one browser. Default 10 minutes. */
  heartbeatEveryMs?: number;
  onError?: (e: BreachBellError) => void;
  /** For tests. */
  fetch?: typeof fetch;
}

const HEARTBEAT_STORAGE_KEY = "breachbell:last-heartbeat";

let transport: Transport | null = null;
let currentUser: Actor = {};
let cspListener: ((e: SecurityPolicyViolationEvent) => void) | null = null;
let visibilityListener: (() => void) | null = null;

export function describeDevice(ua: string): string {
  const browser = /Edg\//.test(ua)
    ? "Edge"
    : /OPR\//.test(ua)
      ? "Opera"
      : /Firefox\//.test(ua)
        ? "Firefox"
        : /Chrome\//.test(ua)
          ? "Chrome"
          : /Safari\//.test(ua)
            ? "Safari"
            : "Browser";
  const os = /iPhone|iPad|iPod/.test(ua)
    ? "iOS"
    : /Android/.test(ua)
      ? "Android"
      : /Windows/.test(ua)
        ? "Windows"
        : /Mac OS X|Macintosh/.test(ua)
          ? "macOS"
          : /Linux/.test(ua)
            ? "Linux"
            : "unknown OS";
  return `${browser} on ${os}`;
}

function actor(extra?: Actor): Actor {
  const device = typeof navigator !== "undefined" ? describeDevice(navigator.userAgent) : undefined;
  return { ...currentUser, ...(device ? { device } : {}), ...extra };
}

function safeStorageGet(k: string): string | null {
  try {
    return window.localStorage.getItem(k);
  } catch {
    return null;
  }
}

function safeStorageSet(k: string, v: string): void {
  try {
    window.localStorage.setItem(k, v);
  } catch {
    // Private mode or storage blocked: heartbeats just become per page load.
  }
}

function maybeHeartbeat(everyMs: number): void {
  const last = Number(safeStorageGet(HEARTBEAT_STORAGE_KEY) ?? 0);
  if (Date.now() - last < everyMs) return;
  safeStorageSet(HEARTBEAT_STORAGE_KEY, String(Date.now()));
  transport?.enqueue({ layer: 3, type: "heartbeat", actor: actor(), details: { component: "browser" } });
}

function hostOf(uri: string): string {
  try {
    return new URL(uri).host || uri;
  } catch {
    return uri; // "inline", "eval", "data" …
  }
}

/** Start BreachBell in the browser. Safe to call more than once (later calls are ignored). */
export function init(opts: BrowserOptions): void {
  if (transport || typeof window === "undefined") return;
  transport = new Transport({
    key: opts.key,
    endpoint: opts.endpoint,
    flushIntervalMs: 10_000,
    maxBatch: 50,
    maxQueue: 500,
    onError: opts.onError,
    fetch: opts.fetch,
  });
  if (!transport.isEnabled) return;

  maybeHeartbeat(opts.heartbeatEveryMs ?? 10 * 60_000);

  if (opts.csp !== false && typeof document !== "undefined") {
    cspListener = (e: SecurityPolicyViolationEvent) => {
      transport?.enqueue({
        layer: 3,
        type: "csp.violation",
        actor: actor(),
        details: {
          directive: e.effectiveDirective || e.violatedDirective,
          blockedHost: hostOf(e.blockedURI),
          documentUrl: `${location.origin}${location.pathname}`,
        },
      });
    };
    document.addEventListener("securitypolicyviolation", cspListener);
  }

  // Send what we have when the tab is hidden or closed (fetch keepalive survives unload).
  visibilityListener = () => {
    if (document.visibilityState === "hidden") void transport?.flush();
  };
  document.addEventListener("visibilitychange", visibilityListener);
}

/** Attach the signed-in user to later events. Pass null on sign-out. */
export function identify(user: { id: string; isAdmin?: boolean } | null): void {
  currentUser = user ? { userId: user.id, ...(user.isAdmin !== undefined ? { isAdmin: user.isAdmin } : {}) } : {};
}

/** Report any supported event. Never throws. */
export function track(type: EventType, details?: Record<string, unknown>, extraActor?: Actor): void {
  transport?.enqueue({ layer: 3, type, actor: actor(extraActor), details });
}

/** Convenience helpers for the auth events BreachBell's detections rely on. */
export const auth = {
  loginFailed: (email?: string) => track("auth.login_failed", email ? { email } : undefined),
  loginSucceeded: (user: { id: string; isAdmin?: boolean }, email?: string) => {
    identify(user);
    track("auth.login_succeeded", email ? { email } : undefined);
  },
  signup: (email?: string) => track("auth.signup", email ? { email } : undefined),
  emailChanged: () => track("auth.email_changed"),
  passwordReset: () => track("auth.password_reset"),
};

export function flush(): Promise<void> {
  return transport?.flush() ?? Promise.resolve();
}

/** Stop and remove listeners (tests, single-page apps tearing down). */
export async function shutdown(): Promise<void> {
  if (cspListener) document.removeEventListener("securitypolicyviolation", cspListener);
  if (visibilityListener) document.removeEventListener("visibilitychange", visibilityListener);
  cspListener = null;
  visibilityListener = null;
  await transport?.close();
  transport = null;
  currentUser = {};
}
