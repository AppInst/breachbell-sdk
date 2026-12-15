import { EventEmitter } from "node:events";
import { describe, expect, it, vi } from "vitest";
import { BreachBell, authPresent, clientCountry, clientIp, safeUrl } from "../src/index";

const SEC = `bb_sec_${"c".repeat(32)}`;

function capture() {
  const sent: Array<{ type: string; layer: number; actor?: Record<string, unknown>; details?: Record<string, unknown> }> = [];
  const fn = vi.fn(async (_url: string, init: RequestInit) => {
    sent.push(...(JSON.parse(String(init.body)).events as typeof sent));
    return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
  });
  return { fetch: fn as unknown as typeof fetch, sent };
}

const headers = (h: Record<string, string>) => (n: string) => h[n];

describe("helpers", () => {
  it("masks sensitive query parameters", () => {
    expect(safeUrl("/reset?token=abc123&page=2")).toBe("/reset?token=[redacted]&page=2");
    expect(safeUrl("/api/orders?limit=50")).toBe("/api/orders?limit=50");
    expect(safeUrl("/search?q=%27%20OR%201%3D1")).toBe("/search?q=' OR 1=1");
  });

  it("finds the client IP behind proxies", () => {
    expect(clientIp(headers({ "x-forwarded-for": "203.0.113.9, 10.0.0.1" }))).toBe("203.0.113.9");
    expect(clientIp(headers({ "cf-connecting-ip": "198.51.100.7" }))).toBe("198.51.100.7");
    expect(clientIp(headers({}), "::ffff:192.0.2.1")).toBe("192.0.2.1");
  });

  it("reads the country only when it is a two-letter code", () => {
    expect(clientCountry(headers({ "cf-ipcountry": "gb" }))).toBe("GB");
    expect(clientCountry(headers({ "cf-ipcountry": "XX1" }))).toBeUndefined();
  });

  it("detects auth from headers or a session-like cookie, without reading values", () => {
    expect(authPresent(headers({ authorization: "Bearer x" }))).toBe(true);
    expect(authPresent(headers({ cookie: "theme=dark; sb-access-token=abc" }))).toBe(true);
    expect(authPresent(headers({ cookie: "theme=dark" }))).toBe(false);
  });
});

describe("BreachBell (long-running server)", () => {
  it("sends a heartbeat on start and records requests via Express middleware", async () => {
    const { fetch, sent } = capture();
    const bb = new BreachBell({ key: SEC, fetch, serverless: false, heartbeatMs: 0, component: "api" });
    const mw = bb.expressMiddleware();
    const res = Object.assign(new EventEmitter(), { statusCode: 401 });
    const next = vi.fn();
    mw(
      {
        method: "post",
        originalUrl: "/login?redirect=/home",
        headers: { "x-forwarded-for": "203.0.113.9", "user-agent": "curl/8" },
        socket: { remoteAddress: "10.0.0.2" },
      },
      res as never,
      next,
    );
    expect(next).toHaveBeenCalledOnce();
    res.emit("finish");
    await bb.flush();
    expect(sent.map((e) => e.type)).toEqual(["heartbeat", "request"]);
    expect(sent[0]?.details).toEqual({ component: "api" });
    expect(sent[1]?.details).toMatchObject({ method: "POST", path: "/login", status: 401, authPresent: false });
    expect(sent[1]?.actor).toMatchObject({ ip: "203.0.113.9", device: "curl/8" });
    await bb.shutdown();
  });

  it("skips health checks and successful static assets but keeps static errors", async () => {
    const { fetch, sent } = capture();
    const bb = new BreachBell({ key: SEC, fetch, serverless: false, heartbeatMs: 0 });
    const get = headers({});
    bb.request({ method: "GET", pathAndQuery: "/health", status: 200, get });
    bb.request({ method: "GET", pathAndQuery: "/app.js", status: 200, get });
    bb.request({ method: "GET", pathAndQuery: "/.env", status: 404, get });
    bb.request({ method: "GET", pathAndQuery: "/old.js", status: 404, get });
    await bb.flush();
    expect(sent.filter((e) => e.type === "request").map((e) => e.details?.path)).toEqual(["/.env", "/old.js"]);
    await bb.shutdown();
  });

  it("fingerprints API keys on data.read and never sends the key itself", async () => {
    const { fetch, sent } = capture();
    const bb = new BreachBell({ key: SEC, fetch, serverless: false, heartbeatMs: 0 });
    await bb.data.read({ ip: "203.0.113.9" }, { table: "customers", rows: 18000, apiKey: "sb_publishable_very_secret_value" });
    await bb.flush();
    const read = sent.find((e) => e.type === "data.read");
    expect(read?.details?.table).toBe("customers");
    expect(String(read?.details?.key)).toMatch(/^[0-9a-f]{8,12}$/);
    expect(JSON.stringify(sent)).not.toContain("very_secret");
    await bb.shutdown();
  });

  it("is a silent no-op without a key and never breaks the app", async () => {
    const errors: string[] = [];
    const bb = new BreachBell({ key: "", serverless: false, onError: (e) => errors.push(e.code) });
    expect(bb.enabled).toBe(false);
    expect(() => bb.request({ method: "GET", pathAndQuery: "/", status: 200, get: headers({}) })).not.toThrow();
    expect(errors).toEqual(["invalid_key"]);
  });
});

describe("wrapFetchHandler (serverless)", () => {
  it("records the request, flushes via waitUntil, and returns the original response", async () => {
    const { fetch, sent } = capture();
    const bb = new BreachBell({ key: SEC, fetch, serverless: true, component: "send-invoice" });
    const pending: Promise<unknown>[] = [];
    const handler = bb.wrapFetchHandler(async () => new Response("ok", { status: 201 }), {
      waitUntil: (p) => pending.push(p),
    });
    const res = await handler(new Request("https://fn.test/send?code=secret123", { method: "POST" }));
    expect(res.status).toBe(201);
    expect(await res.text()).toBe("ok");
    await Promise.all(pending);
    const req = sent.find((e) => e.type === "request");
    expect(req?.details).toMatchObject({ method: "POST", path: "/send", status: 201, url: "/send?code=[redacted]" });
    expect(sent.some((e) => e.type === "heartbeat" && e.details?.component === "send-invoice")).toBe(true);
  });

  it("reports a thrown handler as a 500 and rethrows the original error", async () => {
    const { fetch, sent } = capture();
    const bb = new BreachBell({ key: SEC, fetch, serverless: true });
    const handler = bb.wrapFetchHandler(async () => {
      throw new Error("handler failed");
    });
    await expect(handler(new Request("https://fn.test/x"))).rejects.toThrow("handler failed");
    expect(sent.find((e) => e.type === "request")?.details?.status).toBe(500);
  });

  it("never holds a serverless response more than 1.5 s when ingest hangs and there is no waitUntil", async () => {
    const hanging = (() => new Promise<Response>(() => {})) as unknown as typeof fetch;
    const bb = new BreachBell({ key: SEC, fetch: hanging, serverless: true });
    const handler = bb.wrapFetchHandler(async () => new Response("quick"));
    const started = Date.now();
    const res = await handler(new Request("https://fn.test/"));
    expect(await res.text()).toBe("quick");
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it("returns the response even when ingest is down", async () => {
    const failing = (async () => {
      throw new Error("down");
    }) as unknown as typeof fetch;
    const bb = new BreachBell({ key: SEC, fetch: failing, serverless: true });
    const handler = bb.wrapFetchHandler(async () => new Response("fine"));
    const res = await handler(new Request("https://fn.test/"));
    expect(await res.text()).toBe("fine");
  });
});
