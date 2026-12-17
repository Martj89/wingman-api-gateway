import { fileURLToPath, URL } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Gebaut wird nach internal/web/dist/app; der Go-Dienst bettet das ein.
// Im Entwicklungsmodus leitet Vite API und Login an den laufenden Go-Dienst weiter.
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
