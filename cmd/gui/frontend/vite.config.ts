// cmd\gui\frontend\vite.config.ts
import { defineConfig } from "vite";
import wails from "@wailsio/runtime/plugins/vite";

// https://vitejs.dev/config/
export default defineConfig({
  server: {
    host: "127.0.0.1",
    port: Number(process.env.WAILS_VITE_PORT) || 9245,
    strictPort: true,
  },
  plugins: [wails("./bindings")],
  define: {
    __APP_VERSION__: JSON.stringify(process.env.VITE_APP_VERSION || "dev"),
  },
  build: {
    // Android WebView on older devices may predate Chrome 80. Transpile modern
    // syntax (optional chaining, nullish coalescing, etc.) for the Chrome 64 floor.
    // Runtime APIs still need explicit fallbacks in source code.
    target: ["es2017", "chrome64"],
    cssTarget: "chrome64",
  },
});
