import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './apps',
  testMatch: '**/e2e/*.spec.ts',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: 'list',
  outputDir: './apps/console/.playwright-results',
  // Authenticated smoke may use an explicit real test account. Never persist token-bearing traces.
  use: { trace: 'off' },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
  ],
  // Existing Vite servers may be supplied by the coordinator; tests never start a daemon.
  webServer: [
    {
      command: 'npm run dev:console',
      url: 'http://127.0.0.1:5173',
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
    },
    {
      command: 'npm run dev:connect',
      url: 'http://127.0.0.1:1420',
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
    },
    ...(process.env.LINKLET_CONNECT_PREVIEW_URL === 'http://127.0.0.1:1421' ? [{
      command: 'npm run dev --workspace @linklet/connect -- --port 1421',
      url: 'http://127.0.0.1:1421',
      env: { VITE_CONNECT_PREVIEW: 'true' },
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
    }] : []),
  ],
});
