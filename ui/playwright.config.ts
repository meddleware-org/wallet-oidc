// Playwright configuration: the browser tests of the BUILT page, served by `e2e/server.ts` with the provider's headers and a stub of
// the two sign-in endpoints. Browsers: Chromium locally (set E2E_BROWSERS=all for the rest), and in CI Chromium, Firefox, WebKit and a
// Pixel 7 viewport (the fleet's configuration with its iPhone project left out: this page's brief names four). No test needs a network:
// every request that leaves the server is refused in the tests themselves.

import { definePlaywrightConfig } from '@meddleware/frontend-config/playwright'

// This repository's port (frontend-config's ports.json keeps the others; a request to add this one is in the README).
const port = 4301
// The server's address; 127.0.0.1 and not `localhost`, because the server listens on the IPv4 loopback only.
const origin = `http://127.0.0.1:${port}`

// The fleet's configuration, with the server replaced: the build, then the stand-in provider, ready when its liveness route answers.
const base = definePlaywrightConfig({
  port,
  extra: {
    use: { baseURL: origin, viewport: { width: 1280, height: 900 }, trace: 'retain-on-failure' },
    webServer: {
      command: `npm run build && node e2e/server.ts dist ${port}`,
      url: `${origin}/healthz`,
      // A leftover server on the port would answer with an old build, so it is never reused unless asked.
      reuseExistingServer: process.env.PW_REUSE_SERVER === '1',
      timeout: 180_000,
    },
  },
})

// The configuration Playwright reads.
export default { ...base, projects: base.projects?.filter((project) => project.name !== 'mobile-safari') }
