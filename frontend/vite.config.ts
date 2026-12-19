import { defineConfig, type ProxyOptions } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const target = `http://127.0.0.1:${process.env.SENTINEL_API_PORT ?? '8000'}`
const proxy: Record<string, ProxyOptions> = {
  '/api': { target },
  '/ws/live': { target, ws: true },
  '/docs': { target },
  '/openapi.json': { target },
}

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { host: '127.0.0.1', strictPort: true, proxy },
  preview: { host: '127.0.0.1', strictPort: true, proxy },
})
