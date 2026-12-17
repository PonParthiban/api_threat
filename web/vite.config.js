import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5174,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8081",
        changeOrigin: false,
        timeout: 360000,
        proxyTimeout: 360000,
      },
      "/health": {
        target: "http://127.0.0.1:8081",
        changeOrigin: false,
      },
    },
  },
});
