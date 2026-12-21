import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import type { UserConfig } from "vite";

const require = createRequire(import.meta.url);
const localModules = resolve(__dirname, "node_modules");
const fallbackModules = resolve(__dirname, "../../signal-desk-ui/node_modules");
const hasLocalReact = existsSync(resolve(localModules, "react"));

const reactPluginPath = existsSync(resolve(localModules, "@vitejs/plugin-react"))
  ? "@vitejs/plugin-react"
  : resolve(fallbackModules, "@vitejs/plugin-react/dist/index.cjs");
const reactPluginMod = require(reactPluginPath) as { default?: () => unknown } | (() => unknown);
const reactPlugin = typeof reactPluginMod === "function" ? reactPluginMod : reactPluginMod.default!;

const signalDeskSrc = resolve(__dirname, "../../signal-desk-ui/src");
const signalDeskDist = resolve(__dirname, "../../signal-desk-ui/dist");
const sdkSrc = resolve(__dirname, "../sdk/typescript/src/index.ts");

const alias: Record<string, string> = {
  "@mehtama1234/signal-desk-ui/governance": resolve(signalDeskSrc, "governance/index.ts"),
  "@mehtama1234/signal-desk-ui/story": resolve(signalDeskSrc, "story/index.ts"),
  "@mehtama1234/signal-desk-ui/tokens.css": resolve(signalDeskSrc, "tokens.css"),
  "@mehtama1234/signal-desk-ui/fonts.css": resolve(signalDeskSrc, "fonts.css"),
  "@mehtama1234/signal-desk-ui/governance.css": resolve(signalDeskSrc, "governance/governance.css"),
  "@mehtama1234/signal-desk-ui/style.css": resolve(signalDeskDist, "signal-desk-ui.css"),
  "@mehtama1234/signal-desk-ui": resolve(signalDeskSrc, "core.ts"),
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
        resolve(__dirname, "../../signal-desk-ui"),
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
          if (id.includes("/signal-desk-ui/src/")) {
            return "signal-desk-ui";
          }
          return undefined;
        },
      },
    },
  },
};

export default config;
