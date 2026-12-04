// The sign-in flow as a pure state machine: what the page shows at each step, which events move it, and how every failure maps to
// words. No DOM, no network, no wallet here: `session.ts` does the work and sends events; `view.ts` draws the state; both are thin.
//
// The steps, in order: choose a wallet, connect it, (choose an account when there are several), ask the provider for the message,
// review the message, sign it, check the signature, leave. Connecting and signing are two separate presses on purpose (see README):
// the person sees the exact text before the wallet is asked to sign it.
//
// An event that does not fit the current step is ignored, so a double press or a late answer cannot move the page somewhere wrong.

import type { ProblemId } from './copy.ts'

/** A wallet the page can offer. */
export interface WalletInfo {
  /** An identifier that is unique among the wallets on the page (two wallets may share a name). */
  readonly id: string
  /** The wallet's name, as the wallet gives it. Untrusted text: show it as text only. */
  readonly name: string
  /** The wallet's icon as a `data:image/` URI, or `null` when it has none or it is not a safe data image. */
  readonly icon: string | null
}

/** An account a wallet shared, as the page shows it. The page keeps the full address out of the state. */
export interface AccountInfo {
  /** Its place in the list, from 0. */
  readonly index: number
  /** The address shortened for display. */
  readonly shortAddress: string
}

/** What the page is doing now. */
export type Step =
  | { readonly kind: 'choose'; readonly notice: ProblemId | null }
  | { readonly kind: 'connecting'; readonly wallet: WalletInfo }
  | { readonly kind: 'pick'; readonly wallet: WalletInfo; readonly accounts: readonly AccountInfo[] }
  | { readonly kind: 'preparing'; readonly wallet: WalletInfo }
  | { readonly kind: 'review'; readonly wallet: WalletInfo; readonly message: string; readonly address: string; readonly notice: ProblemId | null }
  | { readonly kind: 'signing'; readonly wallet: WalletInfo; readonly message: string; readonly address: string }
  | { readonly kind: 'checking'; readonly wallet: WalletInfo; readonly message: string; readonly address: string }
  | { readonly kind: 'done'; readonly wallet: WalletInfo; readonly message: string; readonly address: string }
  | { readonly kind: 'stopped'; readonly problem: ProblemId }

/** Everything the view needs. */
export interface State {
  /** The wallets found so far. */
  readonly wallets: readonly WalletInfo[]
  /** Whether the first moments have passed, so an empty list now means "none found" and not "still looking". */
  readonly settled: boolean
  /** The current step. */
  readonly step: Step
}

/** The events that move the page. */
export type Event =
  | { readonly type: 'wallets'; readonly wallets: readonly WalletInfo[] }
  | { readonly type: 'settled' }
  | { readonly type: 'connect'; readonly walletId: string }
  | { readonly type: 'accounts'; readonly accounts: readonly AccountInfo[] }
  | { readonly type: 'account-chosen'; readonly index: number }
  | { readonly type: 'challenge'; readonly message: string; readonly address: string }
  | { readonly type: 'sign' }
  | { readonly type: 'signed' }
  | { readonly type: 'done' }
  | { readonly type: 'back' }
  | { readonly type: 'fail'; readonly problem: ProblemId }

/**
 * The problems that end the attempt: pressing a button again cannot help, because the request itself is spent, refused or unsafe. The
 * person must start again from the app.
 */
export const STOPPING: ReadonlySet<ProblemId> = new Set<ProblemId>([
  'missing-request',
  'timed-out',
  'request-refused',
  'challenge-used',
  'unsafe-redirect',
])

/**
 * The state of a page that has just loaded.
 * @param valid - whether the address carried a usable authorization request
 * @returns the first state: the wallet choice, or a stop when there is no request
 */
export function initialState(valid: boolean): State {
  const step: Step = valid ? { kind: 'choose', notice: null } : { kind: 'stopped', problem: 'missing-request' }
  return { wallets: [], settled: false, step }
}

/**
 * Whether a step is waiting on someone else (the wallet or the provider), so its buttons stay disabled.
 * @param step - a step
 * @returns `true` while the page is waiting
 */
export function isBusy(step: Step): boolean {
  return (
    step.kind === 'connecting' ||
    step.kind === 'preparing' ||
    step.kind === 'signing' ||
    step.kind === 'checking' ||
    step.kind === 'done'
  )
}

/**
 * Applies an event to a state.
 * @param state - the state before
 * @param event - what happened
 * @returns the state after; the same object when the event does not fit the step
 */
export function reduce(state: State, event: Event): State {
  const { step } = state
  switch (event.type) {
    case 'wallets':
      // The list can change at any step (a wallet registers late, or an extension is turned off); the step keeps its own wallet.
      return { ...state, wallets: event.wallets }
    case 'settled':
      return state.settled ? state : { ...state, settled: true }
    case 'connect': {
      if (step.kind !== 'choose') return state
      const wallet = state.wallets.find((w) => w.id === event.walletId)
      return wallet ? { ...state, step: { kind: 'connecting', wallet } } : state
    }
    case 'accounts': {
      if (step.kind !== 'connecting') return state
      if (event.accounts.length === 0) return fail(state, 'no-account')
      if (event.accounts.length === 1) return { ...state, step: { kind: 'preparing', wallet: step.wallet } }
      return { ...state, step: { kind: 'pick', wallet: step.wallet, accounts: event.accounts } }
    }
    case 'account-chosen': {
      if (step.kind !== 'pick' || !step.accounts.some((a) => a.index === event.index)) return state
      return { ...state, step: { kind: 'preparing', wallet: step.wallet } }
    }
    case 'challenge':
      if (step.kind !== 'preparing') return state
      return { ...state, step: { kind: 'review', wallet: step.wallet, message: event.message, address: event.address, notice: null } }
    case 'sign':
      if (step.kind !== 'review') return state
      return { ...state, step: { kind: 'signing', wallet: step.wallet, message: step.message, address: step.address } }
    case 'signed':
      if (step.kind !== 'signing') return state
      return { ...state, step: { kind: 'checking', wallet: step.wallet, message: step.message, address: step.address } }
    case 'done':
      if (step.kind !== 'checking') return state
      return { ...state, step: { kind: 'done', wallet: step.wallet, message: step.message, address: step.address } }
    case 'back':
      // Only where nothing has been asked of the wallet or the provider that is still pending.
      if (step.kind !== 'pick' && step.kind !== 'review') return state
      return { ...state, step: { kind: 'choose', notice: null } }
    case 'fail':
      return fail(state, event.problem)
  }
}

/**
 * Moves to the step a problem leads to. A problem that ends the attempt stops the page. One the person can fix goes back to the
 * wallet choice, except a refused signing request: the message is still valid, so that returns to the review with a notice.
 * @param state - the state before
 * @param problem - what went wrong
 * @returns the state after; unchanged once the page is done or stopped
 */
function fail(state: State, problem: ProblemId): State {
  const { step } = state
  if (step.kind === 'done' || step.kind === 'stopped') return state
  if (STOPPING.has(problem)) return { ...state, step: { kind: 'stopped', problem } }
  // The wallet said no to the signing prompt, and nothing was sent to the provider: the same message can be signed again.
  if (step.kind === 'signing' && problem === 'declined') {
    return { ...state, step: { kind: 'review', wallet: step.wallet, message: step.message, address: step.address, notice: problem } }
  }
  // Everything else starts from the wallet choice: after the provider has seen a signature its challenge is spent.
  return { ...state, step: { kind: 'choose', notice: problem } }
}

/** What a failed call to the provider looked like, without anything the person typed or the provider sent beyond its short code. */
export type ApiFailure =
  | { readonly kind: 'refused'; readonly status: number; readonly code: string }
  | { readonly kind: 'unreachable' }

/** Which call failed. */
export type Stage = 'challenge' | 'verify'

/**
 * The words for a refusal or a failure to reach the provider. The provider's body is `{ "error": "<code>" }` and nothing else (it
 * never holds the address, the signature or the message), so the code is safe to look at and is never shown as it is.
 * @param stage - which call failed
 * @param failure - how it failed
 * @returns the problem to report
 */
export function problemForApi(stage: Stage, failure: ApiFailure): ProblemId {
  if (failure.kind === 'unreachable') return 'network'
  const { status, code } = failure
  if (status === 429 || code === 'too_many_challenges' || code === 'too_many_requests') return 'busy'
  if (status >= 500 || code === 'server_error' || code === 'timeout') return 'server'
  if (stage === 'verify') {
    switch (code) {
      case 'expired_challenge':
        return 'timed-out'
      case 'invalid_challenge':
        return 'challenge-used'
      case 'unsupported_scheme':
        return 'unsupported-scheme'
      default:
        // `invalid_signature`, and `invalid_request` for a value the provider could not read: either way the signature is no good.
        return 'signature-refused'
    }
  }
  switch (code) {
    case 'unsupported_chain':
      return 'chain-refused'
    case 'invalid_address':
      return 'address-refused'
    default:
      // The request itself was refused (unknown client, redirect address, scope, response type, a request object, and so on).
      return 'request-refused'
  }
}

/**
 * Whether an error from a wallet means the person said no. Wallets differ: some use the code 4001 of EIP-1193, some name the error
 * after a rejection, and some only say so in the message.
 * @param error - whatever the wallet threw or rejected with
 * @returns `true` for a rejection by the person
 */
export function isRejection(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false
  const { code, name, message } = error as { code?: unknown; name?: unknown; message?: unknown }
  if (code === 4001 || code === 'ACTION_REJECTED' || code === 'USER_REJECTED') return true
  const text = `${typeof name === 'string' ? name : ''} ${typeof message === 'string' ? message : ''}`
  return /reject|declin|denied|cancel|refus|dismiss|closed/i.test(text)
}

/**
 * The words for an error from a wallet.
 * @param error - whatever the wallet threw or rejected with
 * @returns `declined` when the person said no, otherwise `wallet-failed`
 */
export function problemForWalletError(error: unknown): ProblemId {
  return isRejection(error) ? 'declined' : 'wallet-failed'
}

/**
 * The Sui chains of an account, in the wallet's own order, without repeats. The page tries them in this order and the provider's
 * answer says which it accepts.
 * @param chains - the account's chain ids
 * @returns the ids that start with `sui:` (the CAIP-2 namespace of Sui)
 */
export function suiChains(chains: readonly string[]): string[] {
  return [...new Set(chains.filter((chain) => chain.startsWith('sui:') && chain.length > 4))]
}
