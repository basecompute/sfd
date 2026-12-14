/// <reference types="vitest/config" />
import { fileURLToPath, URL } from 'node:url';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

const apiTarget = process.env.SFD_API_URL ?? 'http://127.0.0.1:7878';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    sourcemap: false,
    // Never inline assets as data: URLs; the CSP only allows 'self'.
    assetsInlineLimit: 0,
    // The daemon serves dist with a strict CSP: keep everything as external files.
    modulePreload: { polyfill: false },
    chunkSizeWarningLimit: 600,
  },
  server: {
    proxy: {
      '/v1': {
        target: apiTarget,
        changeOrigin: false,
        configure: (proxy) => {
          const apiOrigin = new URL(apiTarget).origin;
          proxy.on('proxyReq', (proxyReq, req) => {
            const own = `http://${req.headers.host ?? ''}`;
            if (req.headers.origin === own) proxyReq.setHeader('origin', apiOrigin);
            const ref = req.headers.referer;
            if (typeof ref === 'string' && ref.startsWith(`${own}/`)) proxyReq.setHeader('referer', apiOrigin + ref.slice(own.length));
          });
        },
      },
    },
  },
  preview: {
    port: 4173,
  },
  test: {
    environment: 'jsdom',
    globals: false,
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    css: false,
    restoreMocks: true,
  },
});
