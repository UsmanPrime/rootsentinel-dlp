import { defineConfig } from 'vite';
import { fileURLToPath } from 'node:url';

// Vite's built-in TSX transform; no plugin injects inline scripts, so the built app runs under the enforced CSP.
// The dev server proxies the API and /health to the local backend; no API is simulated. ws: true carries the live
// feed's WebSocket upgrade; changeOrigin stays false, so the backend sees the browser's own Origin.
// ROOTSENTINEL_FRONTEND_DIST can direct build output outside synchronized source storage.
// ROOTSENTINEL_ENTERPRISE_FRONTEND=true builds the enterprise workspace instead of the default pages.
const enterprise = (process.env.ROOTSENTINEL_ENTERPRISE_FRONTEND ?? 'false').toLowerCase();
if (enterprise !== 'true' && enterprise !== 'false') {
  throw new Error('ROOTSENTINEL_ENTERPRISE_FRONTEND must be true or false');
}

export default defineConfig({
  server: { proxy: Object.fromEntries(['/api', '/health'].map((path) => [path, { target: `http://127.0.0.1:${process.env.ROOTSENTINEL_API_PORT || '8000'}`, changeOrigin: false, ws: path === '/api' }])) },
  build: {
    outDir: process.env.ROOTSENTINEL_FRONTEND_DIST || 'dist',
    emptyOutDir: false,
    ...(enterprise === 'true' && {
      rollupOptions: { input: fileURLToPath(new URL('./enterprise.html', import.meta.url)) },
    }),
  },
});
