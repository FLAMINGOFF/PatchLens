import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../python/patchlens/server/_web",
    emptyOutDir: true,
  },
});
