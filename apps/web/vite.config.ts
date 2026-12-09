import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const api = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env.XVAULT_DEV_API ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { target: "es2022", sourcemap: false },
  worker: { format: "es" },
  server: {
    port: 5173,
    proxy: { "/api": api, "/sys": api, "/healthz": api },
  },
});
