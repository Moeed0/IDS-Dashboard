import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run dev` serves the page on its own; the API keeps running on port
// 8501 and these paths go to it.
const api = "http://127.0.0.1:8501";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: Object.fromEntries(
      // Each the start of the API's paths ("/rule" for /rules, /rules-off
      // and /rule-pairs; "/device" for /device and /devices).
      ["/health", "/options", "/overview", "/live", "/alerts", "/rule", "/status", "/archive", "/export", "/intel",
        "/device", "/tls-fingerprints"]
        .map((path) => [path, api]),
    ),
  },
});
