import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Tauri 打包时前端产物放在 ../ui/dist（tauri.conf.json 的 frontendDist 指向这里）。
export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "chrome105",
    sourcemap: false,
  },
  server: {
    port: 1420,
    strictPort: true,
  },
});
