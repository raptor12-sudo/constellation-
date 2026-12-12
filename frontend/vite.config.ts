import { defineConfig } from 'vite';

// Dev server proxies the API to the Rust backend (cargo run, port 8080).
export default defineConfig({
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
    assetsInlineLimit: 0,
    // Cytoscape + fcose live in their own lazily-loaded chunk (~175 kB gzip).
    chunkSizeWarningLimit: 650,
  },
  server: {
    port: 5173,
    proxy: { '/api': { target: 'http://127.0.0.1:8080', changeOrigin: false } },
  },
});
