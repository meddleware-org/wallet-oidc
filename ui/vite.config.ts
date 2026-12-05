// Vite configuration of the login page.
//
// The provider returns `dist/index.html` for `GET /authorize` and serves everything else under `/ui/` from the same folder, so the build
// uses `base: '/ui/'`, hashed asset names and no source maps. The provider's Content-Security-Policy allows `script-src 'self'` and
// `style-src 'self'`, so the build must emit one external script and one external stylesheet and nothing inline: `modulePreload` has no
// polyfill (it would be extra script), `cssCodeSplit` is off (one stylesheet) and the inline limit is zero (no `data:` assets from code).
// `npm run check:dist` proves the result.

import { viteTarget } from '@meddleware/frontend-config/vite'
import { defineConfig } from 'vite'
import type { Plugin } from 'vite'
import { copy } from './src/copy.ts'
import { footer } from './src/footer.ts'

/**
 * Fills the `%copy.name%` placeholders of `index.html` from `src/copy.ts`, so the static page and the scripted page use the same words
 * and a reviewer reads them in one file, and the `%footer.name%` ones from `src/footer.ts` (the company's particulars, from design-tokens). A placeholder with no matching string fails the build instead of shipping the placeholder. It
 * also removes the page's HTML comments, which are for readers of the source.
 * @returns the plugin
 */
function copyPlaceholders(): Plugin {
  return {
    name: 'wallet-oidc-ui:copy',
    transformIndexHtml(html) {
      // The page's comments explain the source; they are not shipped (the documentation standard: comments never ship).
      const bare = html.replace(/[ \t]*<!--[\s\S]*?-->[ \t]*\n?/g, '').replace(/\n[ \t]*\n/g, '\n')
      const sources: Record<string, Record<string, unknown>> = { copy, footer }
      return bare.replace(/%(copy|footer)\.(\w+)%/g, (_match, file: string, name: string) => {
        const text = sources[file]?.[name]
        if (typeof text !== 'string') throw new Error(`index.html asks for ${file}.${name}, which is not a string in src/${file}.ts`)
        // The strings are plain words today; escaping keeps a later `&` or `<` from becoming markup.
        return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      })
    },
  }
}

// The configuration Vite reads.
export default defineConfig({
  // The provider serves the build's files at /ui/.
  base: '/ui/',
  plugins: [copyPlaceholders()],
  build: {
    // The browsers the fleet supports, from the shared browserslist.
    target: viteTarget(),
    // One stylesheet, so the page has one external style and the policy's `style-src 'self'` is enough.
    cssCodeSplit: false,
    // No asset is turned into an inline `data:` address by the build.
    assetsInlineLimit: 0,
    // Vite's preload polyfill is a helper script added to the bundle; a single entry has nothing to preload.
    modulePreload: { polyfill: false },
    // A map would be one more file for the provider to serve, and its extension is not on the provider's list.
    sourcemap: false,
  },
})
