// Every word the login page shows, in one file, so the wording can be reviewed in one place (docs/operations/COPY_STANDARD.md in the
// workspace: plain words, one idea per sentence, say what happened and what to do next, British English).
//
// Nothing else in `src/` holds a user-visible string. The static page (`index.html`) takes its title, heading and no-script text from here
// at build time (the `copy` plugin in `vite.config.ts`), and `tests/copy.test.ts` fails on an empty string, a long sentence or a
// placeholder that has no matching entry.
//
// Wallet names and addresses come from the wallet and are put in with `textContent` by the view, never as markup.

/** The problems the page can report. Each has one sentence for what happened and one for what to do next (see {@link problems}). */
export type ProblemId =
  | 'missing-request'
  | 'declined'
  | 'timed-out'
  | 'request-refused'
  | 'challenge-used'
  | 'chain-refused'
  | 'no-account'
  | 'no-network'
  | 'address-refused'
  | 'unsupported-scheme'
  | 'signature-refused'
  | 'busy'
  | 'network'
  | 'server'
  | 'wallet-failed'
  | 'unsafe-redirect'

/** One problem as two parts: what happened, then what to do. The view joins them with a space. */
export interface ProblemText {
  /** What happened. */
  readonly what: string
  /** What the person should do next. */
  readonly next: string
}

/**
 * What each problem says: one sentence for what happened, one for what to do. A problem that ends the attempt tells the person to go
 * back to the app; one they can fix here tells them to press the button again.
 */
export const problems: Readonly<Record<ProblemId, ProblemText>> = {
  'missing-request': {
    what: 'This page was opened without a sign-in request.',
    next: 'Go back to the app and start again.',
  },
  declined: {
    what: 'You declined the request in your wallet.',
    next: 'Press the button to try again.',
  },
  'timed-out': {
    what: 'This sign-in request has timed out.',
    next: 'Go back to the app and start again.',
  },
  'request-refused': {
    what: 'The sign-in service did not accept this request.',
    next: 'Go back to the app and start again.',
  },
  'challenge-used': {
    what: 'This sign-in request was already used or is no longer valid.',
    next: 'Go back to the app and start again.',
  },
  'chain-refused': {
    what: 'This sign-in service does not accept the network your wallet is using.',
    next: 'Switch network in your wallet or use another wallet, then try again.',
  },
  'no-account': {
    what: 'Your wallet did not share a Sui account.',
    next: 'Unlock it or add an account, then press the button to try again.',
  },
  'no-network': {
    what: 'Your wallet did not say which Sui network its account uses.',
    next: 'Update it or use another wallet, then try again.',
  },
  'address-refused': {
    what: 'The sign-in service could not use the account your wallet shared.',
    next: 'Choose another account or another wallet, then try again.',
  },
  'unsupported-scheme': {
    what: 'This kind of wallet is not supported yet. That includes multi-signature wallets, passkey wallets and zkLogin wallets.',
    next: 'Use another wallet.',
  },
  'signature-refused': {
    what: 'The sign-in service could not check your signature.',
    next: 'Press the button to start again.',
  },
  busy: {
    what: 'There have been too many sign-in attempts just now.',
    next: 'Wait a minute, then press the button to try again.',
  },
  network: {
    what: 'The page could not reach the sign-in service.',
    next: 'Check your connection, then press the button to try again.',
  },
  server: {
    what: 'The sign-in service had a problem.',
    next: 'Wait a moment, then press the button to try again.',
  },
  'wallet-failed': {
    what: 'Your wallet could not finish the request.',
    next: 'Unlock it, then press the button to try again.',
  },
  'unsafe-redirect': {
    what: 'The sign-in service sent an address this page does not trust, so it stopped.',
    next: 'Go back to the app and start again.',
  },
}

/** The words of the page, apart from the problems. Entries that are functions take text from the wallet and put it into a sentence. */
export const copy = {
  /** The page title. */
  title: 'Sign in with your wallet',
  /** The one `h1` (the same words as the title, on purpose: the tab and the page agree). */
  heading: 'Sign in with your wallet',
  /** Shown where JavaScript is off. */
  noscript: 'This page needs JavaScript to talk to your wallet.',
  /** Said once, before the wallets, because the reader may not know the word. */
  intro: 'A wallet is an app that holds your keys and signs for you. Choose yours to sign in.',
  /** The heading of the step that ends the attempt (the sentence in the status region says why). */
  stoppedHeading: 'This sign-in cannot continue',
  /** The heading of the wallet list. */
  walletsHeading: 'Choose your wallet',
  /** The label of the wallet list, read out by a screen reader. */
  walletsLabel: 'Wallets found in this browser',
  /** Shown for the first moments, while wallets announce themselves. */
  looking: 'Looking for your wallets…',
  /** Shown when no wallet offers what this page needs. */
  noWallets: 'No Sui wallet found. Install or unlock one, then reload this page.',
  /** The button that connects one wallet. */
  connectWith: (name: string): string => `Connect ${name}`,
  /** The status while the wallet's connection prompt is open. */
  connecting: (name: string): string => `Waiting for ${name}. Approve the connection in your wallet.`,
  /** The heading of the account choice. */
  pickHeading: 'Choose an account',
  /** The sentence above the account choice. */
  pickIntro: 'Your wallet shared more than one account. Choose the one to sign in with.',
  /** The label of the account choice. */
  accountLabel: 'Account',
  /** One account in the choice: its place in the wallet's list and its shortened address. */
  accountOption: (place: number, address: string): string => `Account ${place}: ${address}`,
  /** The button that takes the chosen account. */
  useAccount: 'Use this account',
  /** The button that goes back to the wallet list. */
  otherWallet: 'Choose another wallet',
  /** The status while the page asks the service for the message. */
  preparing: 'Getting your sign-in message…',
  /** The heading of the signing step. */
  reviewHeading: 'Check the message, then sign in',
  /** The sentence above the message: who is signing in, and what to do. */
  reviewIntro: (address: string): string => `You are signing in as ${address}. Check the message, then press Sign in.`,
  /** Said so the person knows a message is not a payment. */
  reviewSafe: 'Signing a message is free. It cannot spend your money.',
  /** Said so the person knows the request does not wait for ever (the provider keeps a challenge for five minutes). */
  reviewValid: 'This request is valid for 5 minutes.',
  /** The summary of the native details element that holds the message. */
  detailsSummary: 'What am I signing?',
  /** The sentence inside the details, above the exact text. */
  detailsHelp: 'This is the exact text your wallet will sign.',
  /** The button that asks the wallet to sign. This is the second deliberate press. */
  signButton: 'Sign in',
  /** The status while the wallet's signing prompt is open. */
  signing: 'Waiting for your wallet. Approve the message there.',
  /** The status while the service checks the signature. */
  checking: 'Checking your signature…',
  /** The status when the service accepted the signature and the page is leaving. */
  done: 'Signed in. Taking you back to the app…',
} as const

/**
 * The words of one problem as a single status message.
 * @param id - the problem
 * @returns what happened, a space, then what to do next
 */
export function problemMessage(id: ProblemId): string {
  const { what, next } = problems[id]
  return `${what} ${next}`
}
