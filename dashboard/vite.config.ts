import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// The dashboard talks to the socks5-rs REST API. In development we proxy
// `/api`, `/metrics`, and health routes to the running server so the SPA can
// use same-origin relative URLs (matching production, where the API server
// hosts the built assets directly).
export default defineConfig({
  plugins: [vue()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: "http://127.0.0.1:8080", changeOrigin: true },
      "/metrics": { target: "http://127.0.0.1:8080", changeOrigin: true },
    },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
  },
});
