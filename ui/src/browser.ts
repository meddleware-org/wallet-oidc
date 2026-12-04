// The real `Env` for the session: the Wallet Standard for wallets, `fetch` for the provider, `location` for the end of the flow and
// `setTimeout` for the settle timer. The only place the session's inputs meet the browser.

import { postJson } from './api.ts'
import type { Env } from './session.ts'
import { standardWallets } from './wallets.ts'

/**
 * The browser's environment for the session.
 * @returns the wallets, the network and the browser, as `Env`
 */
export function browserEnv(): Env {
  return {
    ...standardWallets(),
    post: postJson,
    // `assign`, not `replace`: the page is only the sign-in step, and the browser's back button then returns to it as it should.
    assign: (url) => {
      location.assign(url)
    },
    later: (ms, fn) => {
      setTimeout(fn, ms)
    },
  }
}
