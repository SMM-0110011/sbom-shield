import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The browser talks only to this server; /api is forwarded to the Express backend,
// so the login cookie stays on one origin.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": process.env.API_URL || "http://localhost:5000",
    },
  },
});
