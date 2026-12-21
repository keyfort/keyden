import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "/ui/",
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/admin": "http://127.0.0.1:8400",
      "/.well-known": "http://127.0.0.1:8400",
      "/healthz": "http://127.0.0.1:8400",
      "/readyz": "http://127.0.0.1:8400",
      "/metrics": "http://127.0.0.1:8400",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
  },
});
