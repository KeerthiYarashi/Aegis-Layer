import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8000",
      "/login": "http://127.0.0.1:8000",
      "/ask": "http://127.0.0.1:8000",
      "/agent": "http://127.0.0.1:8000",
      "/documents": "http://127.0.0.1:8000",
      "/traces": "http://127.0.0.1:8000",
      "/support": "http://127.0.0.1:8000",
      "/health": "http://127.0.0.1:8000",
    },
  },
});
