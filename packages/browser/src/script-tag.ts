/**
 * Script-tag build. Usage:
 *
 *   <script src="https://cdn.jsdelivr.net/npm/@breachbell/browser/dist/breachbell.min.js"
 *           data-key="bb_pub_…" async></script>
 *
 * Optional: data-endpoint="https://…/api/ingest/v1/events", data-csp="false".
 * Exposes window.BreachBell = { identify, track, auth, flush }.
 */
import { auth, flush, identify, init, track } from "./index";

declare global {
  interface Window {
    BreachBell?: { identify: typeof identify; track: typeof track; auth: typeof auth; flush: typeof flush };
  }
}

const script = document.currentScript as HTMLScriptElement | null;
const key = script?.dataset.key;
if (key) {
  init({
    key,
    endpoint: script?.dataset.endpoint || undefined,
    csp: script?.dataset.csp !== "false",
  });
}
window.BreachBell = { identify, track, auth, flush };
