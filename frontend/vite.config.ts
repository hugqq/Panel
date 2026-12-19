import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 18888,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:19999',
        changeOrigin: true,
      },
      '/ws': {
        target: 'ws://127.0.0.1:19999',
        ws: true,
      },
      '/entrance': {
        target: 'http://127.0.0.1:19999',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: '../internal/embedfs/dist',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks: {
          'vendor-heroui': ['@heroui/react'],
          'vendor-icons': ['lucide-react'],
        },
      },
    },
  },
})
