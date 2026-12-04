// The entry point of the login page: reads the request from the address, starts the session and draws what it reports.
//
// Nothing is stored and nothing is asked of any other host: the stylesheet is the design tokens plus `style.css`, the fonts are the
// system's, and the only requests are the two to the provider after the person presses a button.

import '@meddleware/design-tokens/tokens.css'
import './style.css'
import { browserEnv } from './browser.ts'
import { createSession } from './session.ts'
import { readParams } from './params.ts'
import { createView } from './view.ts'

/**
 * An element the page's HTML must contain.
 * @param id - the element's id
 * @returns the element
 * @throws when the element is missing, which would be a mistake in `index.html`
 */
function required(id: string): HTMLElement {
  const node = document.getElementById(id)
  if (node === null) throw new Error(`index.html has no element with the id "${id}"`)
  return node
}

// The view and the session refer to each other: the view's presses call the session, and the session's changes call the view.
/** The session, set just below. */
let session: ReturnType<typeof createSession> | null = null
const view = createView(
  { stage: required('stage'), status: required('status') },
  {
    connect: (id) => void session?.connect(id),
    chooseAccount: (index) => void session?.chooseAccount(index),
    sign: () => void session?.sign(),
    back: () => session?.back(),
  },
)
session = createSession(readParams(location.search), browserEnv(), (state) => view.render(state))
view.render(session.state())
session.start()
