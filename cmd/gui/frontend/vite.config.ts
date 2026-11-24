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
  build: {
    // Keep syntax consumable by older Android System WebView versions.
    // Vite 8 applies this target through Oxc; ES2019 lowers optional chaining
    // and nullish coalescing even when the second target is a modern baseline.
    target: ["es2019", "chrome120"],
    // Keep CSS output at Vite’s native-ESM compatibility floor for older Android System WebView versions.
    cssTarget: "chrome64",
  },
});
