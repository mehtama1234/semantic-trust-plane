import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import type { UserConfig } from "vite";

const require = createRequire(import.meta.url);
const localModules = resolve(__dirname, "node_modules");
const fallbackModules = resolve(__dirname, "../../house-ui/node_modules");
const hasLocalReact = existsSync(resolve(localModules, "react"));

const reactPluginPath = existsSync(resolve(localModules, "@vitejs/plugin-react"))
  ? "@vitejs/plugin-react"
  : resolve(fallbackModules, "@vitejs/plugin-react/dist/index.cjs");
const reactPluginMod = require(reactPluginPath) as { default?: () => unknown } | (() => unknown);
const reactPlugin = typeof reactPluginMod === "function" ? reactPluginMod : reactPluginMod.default!;

const signalDeskSrc = resolve(__dirname, "../../house-ui/src");
const signalDeskRoot = resolve(__dirname, "../../house-ui");
const signalDeskDist = resolve(signalDeskRoot, "dist");
// The package's main stylesheet, read from its own exports map so this file never names it.
const signalDeskStyle = (() => {
  try {
    const exportsMap = JSON.parse(readFileSync(resolve(signalDeskRoot, "package.json"), "utf8")).exports ?? {};
    const rel = exportsMap["./style.css"];
    if (typeof rel === "string") return resolve(signalDeskRoot, rel);
  } catch {
    // The sibling package is not present; vite reports the missing import when it is used.
  }
  return resolve(signalDeskDist, "style.css");
})();
const sdkSrc = resolve(__dirname, "../sdk/typescript/src/index.ts");

const alias: Record<string, string> = {
  "house-ui/governance": resolve(signalDeskSrc, "governance/index.ts"),
  "house-ui/story": resolve(signalDeskSrc, "story/index.ts"),
  "house-ui/tokens.css": resolve(signalDeskSrc, "tokens.css"),
  "house-ui/fonts.css": resolve(signalDeskSrc, "fonts.css"),
  "house-ui/governance.css": resolve(signalDeskSrc, "governance/governance.css"),
  "house-ui/style.css": signalDeskStyle,
  "house-ui": resolve(signalDeskSrc, "core.ts"),
  "@trustplane/sdk": sdkSrc,
};

if (!hasLocalReact && existsSync(fallbackModules)) {
  alias["react/jsx-dev-runtime"] = resolve(fallbackModules, "react/jsx-dev-runtime.js");
  alias["react/jsx-runtime"] = resolve(fallbackModules, "react/jsx-runtime.js");
  alias["react-dom/client"] = resolve(fallbackModules, "react-dom/client.js");
  alias["react-dom"] = resolve(fallbackModules, "react-dom/index.js");
  alias["react"] = resolve(fallbackModules, "react/index.js");
}

const config: UserConfig = {
  base: "./",
  plugins: [reactPlugin() as never],
  resolve: {
    alias,
  },
  server: {
    fs: {
      allow: [
        resolve(__dirname, ".."),
        resolve(__dirname, "../../house-ui"),
      ],
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules/react") || id.includes("node_modules/scheduler")) {
            return "vendor-react";
          }
          if (id.includes("/house-ui/src/")) {
            return "house-ui";
          }
          return undefined;
        },
      },
    },
  },
};

export default config;
