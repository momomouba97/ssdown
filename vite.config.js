import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Desktop build: the Express server (server.js) serves ./dist and the /api proxy on the same origin.
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', emptyOutDir: true },
});
