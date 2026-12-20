import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The built UI is committed in src/pathtrace/web/static/ so `pip install` plus `pathtrace dashboard` work
// with no Node on the machine. `npm run build` rewrites that folder and static/build-info.json.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../src/pathtrace/web/static",
    emptyOutDir: true,
    chunkSizeWarningLimit: 700,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: "react", test: /node_modules[\\/](react|react-dom|react-router|scheduler|react-is)[\\/]/, priority: 30 },
            { name: "flow", test: /node_modules[\\/](@xyflow|@dagrejs|zustand|classcat)[\\/]/, priority: 20 },
            { name: "charts", test: /node_modules[\\/](recharts|d3-[a-z-]+|victory-vendor|internmap|es-toolkit|immer|redux|react-redux|reselect|@reduxjs|decimal\.js-light|tiny-invariant|use-sync-external-store)[\\/]/, priority: 10 },
          ],
        },
      },
    },
  },
  server: {
    // `npm run dev` talks to `python -m pathtrace.web --port 8501`; the page and the API then share an origin.
    proxy: { "/api": "http://127.0.0.1:8501" },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
    css: false,
  },
});
