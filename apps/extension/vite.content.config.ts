import { defineConfig } from "vite";
import { resolve } from "node:path";

// Content scripts cannot be ES modules: build a single classic script.
export default defineConfig({
  build: {
    target: "es2022",
    outDir: "dist",
    emptyOutDir: false,
    sourcemap: false,
    lib: { entry: resolve(import.meta.dirname, "src/content.ts"), name: "xvaultContent", formats: ["iife"], fileName: () => "content.js" },
  },
});
