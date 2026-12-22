import { defineConfig } from 'astro/config';
import { AstroPWAIntegration as AstroPWA } from '@vite-pwa/astro';

export default defineConfig({
  output: 'static',
  build: {
    format: 'file',
    inlineStylesheets: 'never',
  },
  integrations: [
    AstroPWA({
      registerType: 'autoUpdate',
      injectRegister: false,
      manifest: {
        name: 'Vault Studio — Bitwarden Backup Explorer & Diff',
        short_name: 'Vault Studio',
        description:
          'Explore, sort, audit, and compare Bitwarden JSON exports 100% locally in your browser. Zero uploads, works offline.',
        theme_color: '#0b1120',
        background_color: '#0b1120',
        display: 'standalone',
        icons: [
          {
            src: '/icons/icon-192.png',
            sizes: '192x192',
            type: 'image/png',
            purpose: 'any maskable',
          },
          {
            src: '/icons/icon-512.png',
            sizes: '512x512',
            type: 'image/png',
            purpose: 'any maskable',
          },
          {
            src: '/icons/icon.svg',
            sizes: 'any',
            type: 'image/svg+xml',
            purpose: 'any',
          },
        ],
      },
      generateSW: {
        globPatterns: ['**/*.{js,css,html,png,svg,ico}'],
      },
    }),
  ],
});
