import { fileURLToPath, URL } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Builds into internal/web/dist/app, which the Go service embeds.
// In dev mode Vite proxies the API and login to the running Go service.
const backend = process.env.GATEWAY_URL ?? "http://localhost:8080";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  build: { outDir: "../internal/web/dist/app", emptyOutDir: true },
  server: {
    proxy: {
      "/api": backend,
      "/login": backend,
      "/callback": backend,
    },
  },
});
