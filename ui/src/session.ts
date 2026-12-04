// The sign-in session: the work behind the buttons. It talks to a wallet, asks the provider for the message and checks the signature,
// and tells `flow.ts` what happened. It has no DOM and no globals: everything it needs from the outside comes in through `Env`, so the
// tests can run every failure with fakes and the browser build (`browser.ts`) supplies the real wallet standard, `fetch` and `location`.
//
// What it holds in memory while a sign-in is under way (the connected account, the chain, the challenge id and the message) it keeps in
// this closure only, never in the state the view sees, never in storage, and it never logs or shows the signature, the full address or
// the message beyond the details element the view draws from the state.

import type { ProblemId } from './copy.ts'
import { messageBytes, shortAddress } from './encoding.ts'
import { initialState, problemForApi, problemForWalletError, reduce, suiChains } from './flow.ts'
import type { AccountInfo, ApiFailure, Event, State, WalletInfo } from './flow.ts'
import { challengeBody, safeRedirect } from './params.ts'
import type { AuthParams } from './params.ts'

/** How long the page waits for wallets to announce themselves before an empty list means "none found". */
export const SETTLE_MS = 600

/** One account of a connected wallet, ready to sign. */
export interface AccountPort {
  /** The address, as the wallet gave it. */
  readonly address: string
  /** The chain ids the account supports. */
  readonly chains: readonly string[]
  /**
   * Asks the wallet to sign a personal message.
   * @param chain - the chain id to sign for
   * @param bytes - the message bytes
   * @returns the wallet's signature, as the wallet gives it (base64)
   */
  sign(chain: string, bytes: Uint8Array): Promise<string>
}

/** One wallet that can sign in here. */
export interface WalletPort {
  /** What the view shows of it. */
  readonly info: WalletInfo
  /**
   * Asks the wallet to connect (the wallet shows its own prompt).
   * @returns the accounts the person shared
   */
  connect(): Promise<readonly AccountPort[]>
}

/** The answer of a call to the provider. */
export type ApiResult = { readonly kind: 'ok'; readonly body: unknown } | ApiFailure

/** Everything the session needs from the world outside it. */
export interface Env {
  /** The wallets that can sign in here right now. */
  wallets(): readonly WalletPort[]
  /**
   * Calls `listener` whenever a wallet appears or goes away.
   * @param listener - the function to call
   * @returns a function that stops the calls
   */
  onWalletsChange(listener: () => void): () => void
  /**
   * Posts JSON to the provider, same origin, with no credentials.
   * @param path - which endpoint
   * @param body - the JSON body
   * @returns the answer or how it failed
   */
  post(path: '/challenge' | '/verify', body: unknown): Promise<ApiResult>
  /**
   * Sends the browser to the address (the end of the flow).
   * @param url - an address already checked by `safeRedirect`
   */
  assign(url: string): void
  /**
   * Runs `fn` once after `ms` milliseconds.
   * @param ms - the delay
   * @param fn - the function to run
   */
  later(ms: number, fn: () => void): void
}

/** What the view can ask the session to do. */
export interface Session {
  /** The state now. */
  state(): State
  /** Reads the wallets, starts listening for new ones and starts the settle timer. */
  start(): void
  /**
   * The person pressed a wallet's button: connect it and, with one account, fetch the message.
   * @param walletId - the id of the wallet
   */
  connect(walletId: string): Promise<void>
  /**
   * The person chose one of several accounts.
   * @param index - the account's place in the list
   */
  chooseAccount(index: number): Promise<void>
  /** The person pressed Sign in: ask the wallet to sign, then have the provider check it. */
  sign(): Promise<void>
  /** The person wants another wallet. */
  back(): void
}

/** What the session keeps between steps of one attempt. */
interface Held {
  /** The accounts to choose from (the page lists only short forms). */
  accounts: readonly AccountPort[]
  /** The account that will sign. */
  account?: AccountPort
  /** The chain the provider accepted. */
  chain?: string
  /** The provider's identifier for this challenge. */
  challengeId?: string
  /** The text to sign. */
  message?: string
}

/**
 * Reads the provider's answer to `POST /challenge`.
 * @param body - the parsed JSON
 * @returns the text to sign and the challenge id, or `null` when either is missing
 */
function readChallenge(body: unknown): { message: string; challengeId: string } | null {
  if (typeof body !== 'object' || body === null) return null
  const { message, challenge_id: challengeId } = body as { message?: unknown; challenge_id?: unknown }
  if (typeof message !== 'string' || message === '' || typeof challengeId !== 'string' || challengeId === '') return null
  return { message, challengeId }
}

/**
 * Creates the session for one page load.
 * @param params - the authorization request, or `null` when the address had none (the page then stops at once)
 * @param env - the wallets, the network and the browser
 * @param onChange - called with the new state after every change
 * @returns the session
 */
export function createSession(params: AuthParams | null, env: Env, onChange: (state: State) => void): Session {
  let state = initialState(params !== null)
  let held: Held = { accounts: [] }

  /** Applies an event and tells the view. */
  const dispatch = (event: Event): void => {
    const next = reduce(state, event)
    if (next === state) return
    state = next
    onChange(state)
  }
  /** Reports a problem. */
  const fail = (problem: ProblemId): void => dispatch({ type: 'fail', problem })
  /** The wallets as the state lists them. */
  const listWallets = (): readonly WalletInfo[] => env.wallets().map((wallet) => wallet.info)

  /**
   * Asks the provider for the message, trying the account's Sui chains in the wallet's order. A chain the provider does not accept
   * is not an error yet: the next one may be.
   * @param account - the account that will sign
   */
  const prepare = async (account: AccountPort): Promise<void> => {
    if (params === null) return
    for (const chain of suiChains(account.chains)) {
      const result = await env.post('/challenge', challengeBody(params, chain, account.address))
      if (result.kind === 'refused' && result.code === 'unsupported_chain') continue
      if (result.kind !== 'ok') return fail(problemForApi('challenge', result))
      const challenge = readChallenge(result.body)
      if (challenge === null) return fail('server')
      held = { ...held, account, chain, challengeId: challenge.challengeId, message: challenge.message }
      return dispatch({ type: 'challenge', message: challenge.message, address: shortAddress(account.address) })
    }
    // Every chain the wallet offered was refused.
    return fail('chain-refused')
  }

  return {
    state: () => state,

    start() {
      dispatch({ type: 'wallets', wallets: listWallets() })
      // A wallet that registers after the page loaded (an extension that is slow to start) appears in the list when it does.
      env.onWalletsChange(() => dispatch({ type: 'wallets', wallets: listWallets() }))
      env.later(SETTLE_MS, () => dispatch({ type: 'settled' }))
    },

    async connect(walletId) {
      const port = env.wallets().find((wallet) => wallet.info.id === walletId)
      if (state.step.kind !== 'choose' || port === undefined) return
      dispatch({ type: 'connect', walletId })
      let accounts: readonly AccountPort[]
      try {
        accounts = await port.connect()
      } catch (error) {
        return fail(problemForWalletError(error))
      }
      // Accounts for other chains (a wallet that serves several) are of no use here.
      const usable = accounts.filter((account) => suiChains(account.chains).length > 0)
      if (accounts.length > 0 && usable.length === 0) return fail('no-network')
      held = { accounts: usable }
      const infos: AccountInfo[] = usable.map((account, index) => ({ index, shortAddress: shortAddress(account.address) }))
      dispatch({ type: 'accounts', accounts: infos })
      // With one account there is nothing to choose, so the message is fetched at once. With several the person chooses first.
      const only = usable.length === 1 ? usable[0] : undefined
      if (only !== undefined) await prepare(only)
    },

    async chooseAccount(index) {
      const account = held.accounts[index]
      if (state.step.kind !== 'pick' || account === undefined) return
      dispatch({ type: 'account-chosen', index })
      await prepare(account)
    },

    async sign() {
      const { account, chain, challengeId, message } = held
      if (state.step.kind !== 'review' || !account || !chain || !challengeId || message === undefined || params === null) return
      dispatch({ type: 'sign' })
      let signature: unknown
      try {
        signature = await account.sign(chain, messageBytes(message))
      } catch (error) {
        return fail(problemForWalletError(error))
      }
      if (typeof signature !== 'string' || signature === '') return fail('wallet-failed')
      dispatch({ type: 'signed' })
      // From here the provider has the signature and spends the challenge whatever the answer is, so this attempt is over.
      held = { accounts: [] }
      const result = await env.post('/verify', { challenge_id: challengeId, signature })
      if (result.kind !== 'ok') return fail(problemForApi('verify', result))
      const redirect = typeof result.body === 'object' && result.body !== null ? (result.body as { redirect?: unknown }).redirect : undefined
      const target = safeRedirect(redirect, params.redirectUri)
      if (target === null) return fail('unsafe-redirect')
      dispatch({ type: 'done' })
      env.assign(target)
    },

    back() {
      held = { accounts: [] }
      dispatch({ type: 'back' })
    },
  }
}
