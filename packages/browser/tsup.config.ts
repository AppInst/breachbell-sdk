import { defineConfig } from "tsup";

export default defineConfig([
  { entry: ["src/index.ts"], format: ["esm", "cjs"], dts: true, clean: true, noExternal: ["@breachbell/core"] },
  {
    entry: { breachbell: "src/script-tag.ts" },
    format: ["iife"],
    minify: true,
    noExternal: ["@breachbell/core"],
    outExtension: () => ({ js: ".min.js" }),
  },
]);
