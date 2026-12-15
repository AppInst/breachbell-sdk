# BreachBell SDK

Add-ons that let [BreachBell](https://breachbell.dev) see inside your site, so it can catch attacks that an outside scan can't. Each add-on is one of BreachBell's monitoring layers:

| Layer | Package | Runs in | Key to use |
| --- | --- | --- | --- |
| 3 · Front-end snippet | [`@breachbell/browser`](packages/browser) | Your pages | **Public** `bb_pub_…` |
| 4 · Server wrapper | [`@breachbell/node`](packages/node) | Node, Bun, Deno, edge and serverless functions | **Secret** `bb_sec_…` |
| 4 · Server wrapper | [`breachbell/breachbell-php`](php) | PHP 7.4+ | **Secret** `bb_sec_…` |
| 5 · Database audit | [`database/postgres`](database/postgres) | PostgreSQL / Supabase | **Secret** `bb_sec_…` |

Create keys on your site's page in the BreachBell dashboard. The secret key is shown once. Keep it in server environment variables only, never in browser code.

Building with Lovable, Bolt, Cursor or another AI tool? Copy the install prompt from the dashboard, or use [INSTALL_PROMPT.md](INSTALL_PROMPT.md).

## Promises every add-on keeps

- **Never breaks or slows your app.** Events are queued and sent in the background. If BreachBell is unreachable, your app carries on normally, and the add-on retries later or drops events quietly.
- **Never sends content.** No request or response bodies, form fields, cookies, row contents or passwords. Sensitive query parameters are masked, and fields named like passwords, tokens or keys are stripped before sending. API keys are reduced to a short one-way fingerprint.
- **Tells BreachBell it's alive.** Each add-on sends a heartbeat. If one is removed (for example by an AI edit), BreachBell raises a coverage alert.

## Quick start

### Browser (layer 3)

```html
<script src="https://cdn.jsdelivr.net/npm/@breachbell/browser/dist/breachbell.min.js"
        data-key="bb_pub_YOUR_PUBLIC_KEY" async></script>
```

or

```ts
import { init, auth } from "@breachbell/browser";
init({ key: "bb_pub_YOUR_PUBLIC_KEY" });
auth.loginFailed(email);           // after a failed sign-in
auth.loginSucceeded({ id: user.id, isAdmin });
```

Add a `Content-Security-Policy` header to your site so injected scripts produce violation reports the snippet can pass on.

### Node / edge (layer 4)

```ts
import express from "express";
import { breachbell } from "@breachbell/node";

const bb = breachbell({ component: "api" });   // reads BREACHBELL_KEY from the environment
const app = express();
app.use(bb.expressMiddleware());
```

Fetch-style handlers (Next.js route handlers, Supabase Edge Functions, Cloudflare Workers, Deno, Bun, Hono):

```ts
import { breachbell } from "@breachbell/node";
const bb = breachbell({ component: "send-invoice", serverless: true });

Deno.serve(bb.wrapFetchHandler(async (req) => {
  // your function
  return new Response("ok");
}, { waitUntil: (p) => EdgeRuntime.waitUntil(p) }));
```

Always pass `waitUntil` in serverless runtimes (`EdgeRuntime.waitUntil` on Supabase, `ctx.waitUntil` on Cloudflare, `waitUntil` from `@vercel/functions` on Vercel) so events are sent after your response. Without it, the wrapper waits at most 1.5 seconds for sending before returning.

Report the events only your code knows about:

```ts
bb.auth.loginFailed({ ip, userId }, email);
bb.auth.roleChanged({ userId: adminId }, { targetUserId, newRole: "admin", oldRole: "member", elevated: true });
await bb.data.read({ userId, ip }, { table: "customers", rows: result.length, apiKey });
bb.data.export({ userId }, { rows: 18000, format: "csv" });
```

### PHP (layer 4)

```php
require __DIR__ . '/vendor/autoload.php';
\BreachBell\BreachBell::init(getenv('BREACHBELL_KEY'), ['component' => 'web']);

// later, where your code knows:
$bb = \BreachBell\BreachBell::instance();
$bb->loginFailed(\BreachBell\BreachBell::currentActor(), $email);
```

Requests are recorded automatically when each request ends, and sent after the visitor has their response.

### Database (layer 5)

Run [`breachbell_audit.sql`](database/postgres/breachbell_audit.sql), choose tables, then run [`breachbell_sender.sql`](database/postgres/breachbell_sender.sql):

```sql
select breachbell.watch('public.customers');
select breachbell.watch_roles('public.profiles', 'id', 'role', array['admin', 'owner']);
select vault.create_secret('bb_sec_YOUR_SECRET_KEY', 'breachbell_ingest_key');  -- Supabase
```

## Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `BREACHBELL_KEY` | Node, PHP | Secret ingest key |
| `BREACHBELL_ENDPOINT` | Node, PHP | Override the ingest URL (self-hosted or staging) |

## Development

```sh
npm install
npm test            # JS tests (core, browser, node)
php php/tests/run.php
npm run build
```

The ingest contract these packages implement is documented in BreachBell's `docs/ingest-api.md`.

## License

MIT
