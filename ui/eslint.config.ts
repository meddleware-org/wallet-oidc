// ESLint configuration: the fleet's shared one (TypeScript recommended rules, browser-compatibility against the shared browserslist),
// plus this page's own rules for the privacy promise: no browser storage, no cookie and no console output in the page's code. The
// shared configuration is named for Vue; with no `.vue` file here it lints TypeScript only.

import { vueApp } from '@meddleware/frontend-config/eslint'

// The configuration ESLint reads.
export default vueApp({
  // The prefix of every config object's name, so a message says which configuration it came from.
  name: 'wallet-oidc-ui',
  // `dist/` is build output; the shared configuration already ignores it, the playwright report and traces too.
  ignores: ['**/dist/**'],
  extra: [
    {
      name: 'wallet-oidc-ui/privacy',
      // The page's own code, not the tests (which read storage to prove there is none).
      files: ['src/**/*.ts'],
      rules: {
        // Nothing the person does, signs or sees may reach a console: no signature, no address, no message.
        'no-console': 'error',
        // The authorization request stays in the address; nothing is kept in the browser (docs/DESIGN.md, "Privacy and safety").
        'no-restricted-globals': [
          'error',
          { name: 'localStorage', message: 'The page stores nothing.' },
          { name: 'sessionStorage', message: 'The page stores nothing.' },
          { name: 'indexedDB', message: 'The page stores nothing.' },
          { name: 'caches', message: 'The page stores nothing.' },
          { name: 'XMLHttpRequest', message: 'Use api.ts: same origin, no credentials.' },
        ],
        'no-restricted-properties': [
          'error',
          { object: 'document', property: 'cookie', message: 'The page sets no cookie.' },
          { object: 'window', property: 'localStorage', message: 'The page stores nothing.' },
          { object: 'window', property: 'sessionStorage', message: 'The page stores nothing.' },
          { object: 'navigator', property: 'sendBeacon', message: 'The page makes only the two calls in api.ts.' },
        ],
        // No dynamic code and no HTML strings: text goes in through textContent.
        'no-eval': 'error',
        'no-implied-eval': 'error',
        'no-restricted-syntax': [
          'error',
          { selector: "AssignmentExpression[left.property.name='innerHTML']", message: 'Use textContent: wallet and server text is never markup.' },
          { selector: "AssignmentExpression[left.property.name='outerHTML']", message: 'Use textContent: wallet and server text is never markup.' },
          { selector: "CallExpression[callee.property.name='insertAdjacentHTML']", message: 'Use textContent: wallet and server text is never markup.' },
        ],
      },
    },
  ],
})
