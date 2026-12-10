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
    // Preserve the project's ES2019 syntax baseline; runtime APIs need explicit fallbacks.
    target: ["es2019", "chrome70"],
    // Keep the existing Android WebView CSS compatibility baseline.
    cssTarget: "chrome64",
  },
});
