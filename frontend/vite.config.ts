import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  build: { assetsInlineLimit: 0 }, // the content security policy allows files from our own origin only
  server: { host: "127.0.0.1", proxy: { "/api": "http://127.0.0.1:8700", "/recorded": "http://127.0.0.1:8700" } },
});
