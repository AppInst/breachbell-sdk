# BreachBell install prompt

The dashboard fills in `{{PUBLIC_KEY}}` and `{{ENDPOINT}}`. The secret key is never placed in the prompt: the person pastes it into their platform's secrets store themselves.

---

Add BreachBell security monitoring to this app. Follow these steps exactly, and don't change any existing behaviour.

1. **Front-end snippet.** Add this tag to the main HTML layout, inside `<head>`, so it loads on every page:
   `<script src="https://cdn.jsdelivr.net/npm/@breachbell/browser/dist/breachbell.min.js" data-key="{{PUBLIC_KEY}}" data-endpoint="{{ENDPOINT}}" async></script>`
   Where the app handles sign-in, call `window.BreachBell?.auth.loginFailed(email)` after a failed sign-in and `window.BreachBell?.auth.loginSucceeded({ id: user.id, isAdmin })` after a successful one. Call `window.BreachBell?.identify(null)` on sign-out.

2. **Secret key.** Ask me to add a secret named `BREACHBELL_KEY` in the app's secrets / environment settings. Never put its value in code, in the browser, or in this chat.

3. **Server functions.** For every server or edge function (for example each Supabase Edge Function), install `@breachbell/node` (Deno: `import { breachbell } from "npm:@breachbell/node"`) and wrap the handler:
   `const bb = breachbell({ component: "<function name>", serverless: true, endpoint: "{{ENDPOINT}}" });`
   `Deno.serve(bb.wrapFetchHandler(handler, { waitUntil: (p) => EdgeRuntime.waitUntil(p) }));`
   Don't change what the handler does. If a function reads or exports many rows of user data, also call `bb.data.read(...)` or `bb.data.export(...)` with the table name and row count (never the rows themselves).

4. **Database audit.** If the app uses Supabase or Postgres, create a migration from https://github.com/AppInst/breachbell-sdk/blob/main/database/postgres/breachbell_audit.sql, then call `select breachbell.watch('public.<table>')` for every table that holds user or business data, and `select breachbell.watch_roles('public.<profiles table>', '<id column>', '<role column>', array['admin'])` if users have roles. Then apply `breachbell_sender.sql` and ask me to store the secret key in Vault as `breachbell_ingest_key`.

5. **Security header.** If the app doesn't already send a `Content-Security-Policy` header, add a report-only one listing the script sources the app actually uses, so BreachBell can spot injected scripts.

6. **Check.** Load the app once and confirm there are no console errors from BreachBell. Tell me which functions you wrapped and which tables you're watching.

Rules: never log or send passwords, tokens, keys, cookies or request bodies. Never block or slow a user request because BreachBell is unreachable. Keep every existing test passing.
