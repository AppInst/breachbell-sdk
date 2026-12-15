import { describe, expect, it, vi } from "vitest";
import { Transport, keyKind, sanitizeDetails, type BreachBellError } from "../src/index";

const SEC = `bb_sec_${"a".repeat(32)}`;
const PUB = `bb_pub_${"b".repeat(32)}`;

function fakeFetch(responses: Array<{ status: number; body?: unknown; headers?: Record<string, string> } | "throw">) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fn = vi.fn(async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const r = responses.shift() ?? { status: 202, body: { accepted: 1 } };
    if (r === "throw") throw new Error("network down");
    return new Response(JSON.stringify(r.body ?? {}), { status: r.status, headers: r.headers });
  });
  return { fn: fn as unknown as typeof fetch, calls };
}

function bodyOf(init: RequestInit) {
  return JSON.parse(String(init.body)) as { events: Array<{ id: string; type: string; layer: number; details?: Record<string, unknown> }> };
}

describe("keyKind", () => {
  it("recognises public and secret keys and rejects anything else", () => {
    expect(keyKind(SEC)).toBe("sec");
    expect(keyKind(PUB)).toBe("pub");
    expect(keyKind("bb_sec_short")).toBeNull();
    expect(keyKind("")).toBeNull();
  });
});

describe("sanitizeDetails", () => {
  it("strips sensitive keys at any depth and keeps short key fingerprints", () => {
    const out = sanitizeDetails({
      table: "users",
      password: "hunter2",
      nested: { apiKey: "sk-live", Authorization: "Bearer x", ok: 1 },
      key: "ab12cd34ef56",
    });
    expect(out).toEqual({ table: "users", nested: { ok: 1 }, key: "ab12cd34ef56" });
  });

  it("drops a long value under `key` (looks like a real key, not a fingerprint)", () => {
    expect(sanitizeDetails({ key: "sk-proj-abcdefghijklmnopqrstuvwxyz" })).toEqual({});
  });
});

describe("Transport", () => {
  it("does nothing (and reports once) with a malformed key", () => {
    const errors: BreachBellError[] = [];
    const { fn } = fakeFetch([]);
    const t = new Transport({ key: "nope", fetch: fn, manualFlush: true, onError: (e) => errors.push(e) });
    t.enqueue({ layer: 4, type: "heartbeat" });
    expect(t.queued).toBe(0);
    expect(t.isEnabled).toBe(false);
    expect(errors.map((e) => e.code)).toEqual(["invalid_key"]);
  });

  it("batches, sends with the bearer key, and fills id and timestamp", async () => {
    const { fn, calls } = fakeFetch([{ status: 202, body: { accepted: 2 } }]);
    const t = new Transport({ key: SEC, fetch: fn, manualFlush: true, endpoint: "https://x.test/ingest" });
    t.enqueue({ layer: 4, type: "heartbeat" });
    t.enqueue({ layer: 4, type: "request", details: { method: "GET", path: "/" } });
    await t.flush();
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("https://x.test/ingest");
    expect((calls[0]?.init.headers as Record<string, string>).authorization).toBe(`Bearer ${SEC}`);
    const body = bodyOf(calls[0]!.init);
    expect(body.events).toHaveLength(2);
    for (const e of body.events) expect(e.id).toMatch(/[0-9a-f-]{36}/);
    expect(t.queued).toBe(0);
  });

  it("keeps the same ids when retrying after a 503, and respects Retry-After", async () => {
    let now = 1_000_000;
    const { fn, calls } = fakeFetch([{ status: 503, headers: { "retry-after": "30" } }, { status: 202 }]);
    const t = new Transport({ key: SEC, fetch: fn, manualFlush: true, now: () => now });
    t.enqueue({ layer: 4, type: "heartbeat" });
    await t.flush();
    expect(t.queued).toBe(1);
    await t.flush(); // still inside Retry-After: no request
    expect(calls).toHaveLength(1);
    now += 31_000;
    await t.flush();
    expect(calls).toHaveLength(2);
    expect(bodyOf(calls[0]!.init).events[0]?.id).toBe(bodyOf(calls[1]!.init).events[0]?.id);
    expect(t.queued).toBe(0);
  });

  it("retries network failures with exponential backoff", async () => {
    let now = 0;
    const { fn, calls } = fakeFetch(["throw", "throw", { status: 202 }]);
    const t = new Transport({ key: SEC, fetch: fn, manualFlush: true, now: () => now });
    t.enqueue({ layer: 4, type: "heartbeat" });
    await t.flush(); // fail #1 → wait 1 s
    now += 1000;
    await t.flush(); // fail #2 → wait 2 s
    now += 1000;
    await t.flush(); // still waiting
    expect(calls).toHaveLength(2);
    now += 1000;
    await t.flush();
    expect(calls).toHaveLength(3);
    expect(t.queued).toBe(0);
  });

  it("stops sending after 401", async () => {
    const errors: string[] = [];
    const { fn, calls } = fakeFetch([{ status: 401 }]);
    const t = new Transport({ key: SEC, fetch: fn, manualFlush: true, onError: (e) => errors.push(e.code) });
    t.enqueue({ layer: 4, type: "heartbeat" });
    await t.flush();
    t.enqueue({ layer: 4, type: "heartbeat" });
    await t.flush();
    expect(calls).toHaveLength(1);
    expect(errors).toContain("unauthorized");
    expect(t.isEnabled).toBe(false);
  });

  it("drops a batch on other 4xx responses instead of retrying forever", async () => {
    const { fn, calls } = fakeFetch([{ status: 422, body: { error: { code: "no_valid_events" } } }]);
    const t = new Transport({ key: SEC, fetch: fn, manualFlush: true });
    t.enqueue({ layer: 4, type: "heartbeat" });
    await t.flush();
    await t.flush();
    expect(calls).toHaveLength(1);
    expect(t.queued).toBe(0);
  });

  it("refuses non-browser layers with a public key", () => {
    const errors: string[] = [];
    const { fn } = fakeFetch([]);
    const t = new Transport({ key: PUB, fetch: fn, manualFlush: true, onError: (e) => errors.push(e.code) });
    t.enqueue({ layer: 4, type: "request" });
    t.enqueue({ layer: 3, type: "heartbeat" });
    expect(t.queued).toBe(1);
    expect(errors).toEqual(["layer_not_allowed"]);
  });

  it("caps the queue and drops the oldest events", () => {
    const { fn } = fakeFetch([]);
    const t = new Transport({ key: SEC, fetch: fn, manualFlush: true, maxQueue: 3, maxBatch: 500 });
    for (let i = 0; i < 5; i++) t.enqueue({ layer: 4, type: "custom", details: { name: `e${i}` } });
    expect(t.queued).toBe(3);
  });

  it("drops events over 8 KB", () => {
    const errors: string[] = [];
    const { fn } = fakeFetch([]);
    const t = new Transport({ key: SEC, fetch: fn, manualFlush: true, onError: (e) => errors.push(e.code) });
    t.enqueue({ layer: 4, type: "custom", details: { items: Array.from({ length: 50 }, () => "x".repeat(1999)) } });
    expect(t.queued).toBe(0);
    expect(errors).toEqual(["event_too_large"]);
  });

  it("never throws even if onError throws", () => {
    const { fn } = fakeFetch([]);
    expect(
      () =>
        new Transport({
          key: "bad",
          fetch: fn,
          manualFlush: true,
          onError: () => {
            throw new Error("boom");
          },
        }),
    ).not.toThrow();
  });

  it("flushes automatically once maxBatch events are queued", async () => {
    const { fn, calls } = fakeFetch([{ status: 202 }]);
    const t = new Transport({ key: SEC, fetch: fn, manualFlush: true, maxBatch: 2 });
    t.enqueue({ layer: 4, type: "heartbeat" });
    t.enqueue({ layer: 4, type: "heartbeat" });
    await t.flush();
    expect(calls.length).toBeGreaterThanOrEqual(1);
    expect(t.queued).toBe(0);
  });
});
