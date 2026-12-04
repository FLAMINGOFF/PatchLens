import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  build: {
    outDir: "../python/patchlens/server/_web/report",
    emptyOutDir: true,
    cssCodeSplit: false,
    modulePreload: false,
    lib: {
      entry: "src/reportCfg.tsx",
      name: "PatchLensReport",
      formats: ["iife"],
      fileName: () => "cfg.js",
      cssFileName: "cfg",
    },
    rolldownOptions: { output: { codeSplitting: false } },
  },
});
