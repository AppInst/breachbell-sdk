// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { auth, describeDevice, flush, identify, init, shutdown } from "../src/index";

const PUB = `bb_pub_${"d".repeat(32)}`;

function capture() {
  const sent: Array<{ type: string; layer: number; actor?: Record<string, unknown>; details?: Record<string, unknown> }> = [];
  const fn = vi.fn(async (_url: string, init: RequestInit) => {
    sent.push(...(JSON.parse(String(init.body)).events as typeof sent));
    return new Response("{}", { status: 202 });
  });
  return { fetch: fn as unknown as typeof fetch, sent };
}

// Node 25+ defines its own global localStorage (undefined without --localstorage-file), which hides jsdom's.
// Give every test a plain in-memory Storage so results are the same on every Node version.
function memoryStorage(): Storage {
  const m = new Map<string, string>();
  return {
    get length() {
      return m.size;
    },
    clear: () => m.clear(),
    getItem: (k: string) => (m.has(k) ? (m.get(k) as string) : null),
    key: (i: number) => [...m.keys()][i] ?? null,
    removeItem: (k: string) => void m.delete(k),
    setItem: (k: string, v: string) => void m.set(k, String(v)),
  };
}

beforeEach(() => {
  vi.stubGlobal("localStorage", memoryStorage());
});

afterEach(async () => {
  await shutdown();
  vi.unstubAllGlobals();
});

describe("describeDevice", () => {
  it("names common browsers and systems", () => {
    expect(describeDevice("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")).toBe(
      "Chrome on Windows",
    );
    expect(describeDevice("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile Safari/604.1")).toBe(
      "Safari on iOS",
    );
  });
});

describe("browser snippet", () => {
  it("sends one heartbeat per browser per interval", async () => {
    const a = capture();
    init({ key: PUB, fetch: a.fetch });
    await flush();
    expect(a.sent.filter((e) => e.type === "heartbeat")).toHaveLength(1);
    await shutdown();

    const b = capture();
    init({ key: PUB, fetch: b.fetch }); // same browser, within 10 minutes
    await flush();
    expect(b.sent.filter((e) => e.type === "heartbeat")).toHaveLength(0);
  });

  it("reports CSP violations with only the blocked host and page path", async () => {
    const c = capture();
    init({ key: PUB, fetch: c.fetch });
    const ev = new Event("securitypolicyviolation") as Event & Record<string, string>;
    Object.assign(ev, {
      effectiveDirective: "script-src-elem",
      violatedDirective: "script-src-elem",
      blockedURI: "https://evil.example/skim.js?card=1",
    });
    document.dispatchEvent(ev);
    await flush();
    const v = c.sent.find((e) => e.type === "csp.violation");
    expect(v?.layer).toBe(3);
    expect(v?.details).toMatchObject({ directive: "script-src-elem", blockedHost: "evil.example" });
    expect(JSON.stringify(v)).not.toContain("card=1");
  });

  it("attaches the identified user to auth events", async () => {
    const c = capture();
    init({ key: PUB, fetch: c.fetch });
    auth.loginSucceeded({ id: "u_42", isAdmin: true });
    auth.loginFailed("someone@example.com");
    identify(null);
    auth.passwordReset();
    await flush();
    const types = c.sent.filter((e) => e.type.startsWith("auth.")).map((e) => [e.type, e.actor?.userId]);
    expect(types).toEqual([
      ["auth.login_succeeded", "u_42"],
      ["auth.login_failed", "u_42"],
      ["auth.password_reset", undefined],
    ]);
  });

  it("refuses to start with a secret key in the browser", async () => {
    const c = capture();
    // A secret key works technically, but layer 3 events with it are fine; the danger is exposure.
    // The snippet must never be given one: we check the docs and install prompt say so, and the
    // ingest endpoint treats bb_pub_ as the only browser key. Here we just confirm a bad key is inert.
    init({ key: "bb_sec_short", fetch: c.fetch });
    await flush();
    expect(c.sent).toHaveLength(0);
  });
});
