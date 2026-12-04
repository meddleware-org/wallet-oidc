// Vitest configuration: the unit tests in `tests/`. They run in Node; the one test that draws the page opts in to jsdom with a comment
// at its top. The real-browser tests are in `e2e/` and run under Playwright (`npm run test:e2e`).

import { defineConfig } from 'vitest/config'

// The configuration Vitest reads.
export default defineConfig({
  test: {
    // Only unit tests: Playwright's specs in `e2e/` must not be picked up here.
    include: ['tests/**/*.test.ts'],
    environment: 'node',
  },
})
