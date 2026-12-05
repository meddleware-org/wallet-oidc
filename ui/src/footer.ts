// The footer's words: the trading disclosure a company's website must show (registered name, where registered, number, registered office)
// and a contact address. They are the company's legal particulars, so they come from the shared source, `@meddleware/design-tokens`
// `notice.json`, not from `copy.ts`.
//
// Only the build reads this file (the `copy` plugin in `vite.config.ts` puts the words into the static `index.html`); no script imports it,
// so the rest of `notice.json` (the Companies House link among it) never reaches the page's script, which must name no external host.

import notice from '@meddleware/design-tokens/notice.json' with { type: 'json' }

/** The footer's two strings, for the `%footer.name%` placeholders of `index.html`. */
export const footer = {
  /** The trading disclosure. */
  disclosure: notice.entity.disclosure,
  /** The contact address, after the disclosure. */
  contact: `Contact: ${notice.contacts.general}`,
} as const
