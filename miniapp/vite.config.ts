import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  base: './',
  plugins: [react()],
  define: {
    global: 'globalThis',
  },
  build: {
    target: 'es2022',
    rollupOptions: {
      output: {
        manualChunks: {
          react: ['react', 'react-dom'],
          toncore: ['@ton/core', '@ton/ton', 'buffer'],
          tonconnect: ['@tonconnect/ui-react'],
        },
      },
    },
  },
});
