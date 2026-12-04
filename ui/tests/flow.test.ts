// Unit tests for the state machine: every step, every event that moves it, every failure and where it leads, and the rule that an
// event which does not fit the step changes nothing.

import { describe, expect, it } from 'vitest'
import type { ProblemId } from '../src/copy.ts'
import { initialState, isBusy, isRejection, problemForApi, problemForWalletError, reduce, STOPPING, suiChains } from '../src/flow.ts'
import type { AccountInfo, Event, State, WalletInfo } from '../src/flow.ts'

/** A wallet. */
const wallet: WalletInfo = { id: 'Test Wallet', name: 'Test Wallet', icon: null }
/** Two accounts. */
const accounts: AccountInfo[] = [{ index: 0, shortAddress: '0xab12…ab12' }, { index: 1, shortAddress: '0xcd34…cd34' }]

/**
 * Applies events in order.
 * @param events - the events
 * @param from - the state to start from
 * @returns the state after them
 */
function run(events: Event[], from: State = initialState(true)): State {
  return events.reduce(reduce, from)
}

/** The state with a wallet listed, ready for a press. */
const listed = run([{ type: 'wallets', wallets: [wallet] }])
/** The state at the review step. */
const review = run([{ type: 'connect', walletId: wallet.id }, { type: 'accounts', accounts: [accounts[0] as AccountInfo] }, { type: 'challenge', message: 'the text', address: '0xab12…ab12' }], listed)

// The first state decides whether the page offers a wallet or stops at once.
describe('the first state', () => {
  it('offers the wallet choice when the request is usable', () => {
    expect(initialState(true)).toEqual({ wallets: [], settled: false, step: { kind: 'choose', notice: null } })
  })

  it('stops at once when it is not', () => {
    expect(initialState(false).step).toEqual({ kind: 'stopped', problem: 'missing-request' })
  })
})

// Wallets can appear at any time, so the list is state of its own, apart from the step.
describe('the wallets', () => {
  it('are listed as they arrive, at any step', () => {
    expect(listed.wallets).toEqual([wallet])
    expect(reduce(review, { type: 'wallets', wallets: [] }).step).toBe(review.step)
  })

  it('stop being "looked for" after the settle event, once', () => {
    const settled = reduce(initialState(true), { type: 'settled' })
    expect(settled.settled).toBe(true)
    expect(reduce(settled, { type: 'settled' })).toBe(settled)
  })
})

// The happy path, one event at a time, and the two places it can branch (several accounts, and busy steps).
describe('the way through', () => {
  it('goes choose, connecting, preparing, review, signing, checking, done for one account', () => {
    const steps = [
      { type: 'connect', walletId: wallet.id },
      { type: 'accounts', accounts: [accounts[0]] },
      { type: 'challenge', message: 'the text', address: '0xab12…ab12' },
      { type: 'sign' },
      { type: 'signed' },
      { type: 'done' },
    ] as Event[]
    const kinds = [listed, ...steps.map((_, i) => run(steps.slice(0, i + 1), listed))].map((s) => s.step.kind)
    expect(kinds).toEqual(['choose', 'connecting', 'preparing', 'review', 'signing', 'checking', 'done'])
  })

  it('asks which account only when there are several', () => {
    const picked = run([{ type: 'connect', walletId: wallet.id }, { type: 'accounts', accounts }], listed)
    expect(picked.step).toMatchObject({ kind: 'pick', accounts })
    expect(reduce(picked, { type: 'account-chosen', index: 1 }).step.kind).toBe('preparing')
  })

  it('keeps the message, and only a short address, in the review', () => {
    expect(review.step).toEqual({ kind: 'review', wallet, message: 'the text', address: '0xab12…ab12', notice: null })
  })

  it('is busy exactly while it waits for the wallet or the provider', () => {
    const waiting = ['connecting', 'preparing', 'signing', 'checking', 'done']
    for (const kind of ['choose', 'connecting', 'pick', 'preparing', 'review', 'signing', 'checking', 'done', 'stopped']) {
      const step = { kind, wallet, accounts, message: '', address: '', notice: null, problem: 'server' } as unknown as State['step']
      expect(isBusy(step), kind).toBe(waiting.includes(kind))
    }
  })
})

describe('an event that does not fit the step', () => {
  it('changes nothing', () => {
    // Each pair is a double press, a late answer or an event for another step: the same state must come back, not a new one.
    const cases: Array<[State, Event]> = [
      [initialState(true), { type: 'sign' }],
      [initialState(true), { type: 'signed' }],
      [initialState(true), { type: 'done' }],
      [initialState(true), { type: 'accounts', accounts }],
      [initialState(true), { type: 'challenge', message: 'x', address: 'y' }],
      [initialState(true), { type: 'back' }],
      [listed, { type: 'connect', walletId: 'No Such Wallet' }],
      [review, { type: 'connect', walletId: wallet.id }],
      [review, { type: 'challenge', message: 'another', address: 'y' }],
      [review, { type: 'signed' }],
      [reduce(review, { type: 'sign' }), { type: 'sign' }],
      [reduce(review, { type: 'sign' }), { type: 'back' }],
      [initialState(false), { type: 'connect', walletId: wallet.id }],
    ]
    for (const [state, event] of cases) expect(reduce(state, event), JSON.stringify(event)).toBe(state)
  })

  it('cannot choose an account that was not offered', () => {
    const picked = run([{ type: 'connect', walletId: wallet.id }, { type: 'accounts', accounts }], listed)
    expect(reduce(picked, { type: 'account-chosen', index: 7 })).toBe(picked)
  })

  it('does not leave the end: nothing moves a finished or stopped page', () => {
    const done = run([{ type: 'sign' }, { type: 'signed' }, { type: 'done' }], review)
    expect(reduce(done, { type: 'fail', problem: 'server' })).toBe(done)
    const stopped = reduce(review, { type: 'fail', problem: 'timed-out' })
    expect(reduce(stopped, { type: 'fail', problem: 'declined' })).toBe(stopped)
  })
})

// "Choose another wallet" is offered only where nothing is pending at the wallet or the provider.
describe('going back', () => {
  it('returns to the wallet choice from the account choice and from the review', () => {
    const picked = run([{ type: 'connect', walletId: wallet.id }, { type: 'accounts', accounts }], listed)
    expect(reduce(picked, { type: 'back' }).step).toEqual({ kind: 'choose', notice: null })
    expect(reduce(review, { type: 'back' }).step).toEqual({ kind: 'choose', notice: null })
  })
})

describe('every problem', () => {
  // The complete list, so a new problem added to copy.ts without a rule here makes a test below fail.
  const all: ProblemId[] = [
    'missing-request', 'declined', 'timed-out', 'request-refused', 'challenge-used', 'chain-refused', 'no-account', 'no-network',
    'address-refused', 'unsupported-scheme', 'signature-refused', 'busy', 'network', 'server', 'wallet-failed', 'unsafe-redirect',
  ]

  it('stops the page when pressing a button again cannot help', () => {
    for (const problem of STOPPING) expect(reduce(review, { type: 'fail', problem }).step, problem).toEqual({ kind: 'stopped', problem })
  })

  it('lets the person start again from the wallet choice when they can fix it', () => {
    for (const problem of all.filter((p) => !STOPPING.has(p) && p !== 'declined')) {
      const connecting = run([{ type: 'connect', walletId: wallet.id }], listed)
      expect(reduce(connecting, { type: 'fail', problem }).step, problem).toEqual({ kind: 'choose', notice: problem })
      const signing = reduce(review, { type: 'sign' })
      expect(reduce(signing, { type: 'fail', problem }).step, problem).toEqual({ kind: 'choose', notice: problem })
    }
  })

  it('returns a declined signature to the same message, because nothing reached the provider', () => {
    const signing = reduce(review, { type: 'sign' })
    expect(reduce(signing, { type: 'fail', problem: 'declined' }).step).toEqual({ kind: 'review', wallet, message: 'the text', address: '0xab12…ab12', notice: 'declined' })
  })

  it('returns a declined connection to the wallet choice', () => {
    const connecting = run([{ type: 'connect', walletId: wallet.id }], listed)
    expect(reduce(connecting, { type: 'fail', problem: 'declined' }).step).toEqual({ kind: 'choose', notice: 'declined' })
  })

  it('starts again from the wallet choice after the provider has seen a signature', () => {
    const checking = run([{ type: 'sign' }, { type: 'signed' }], review)
    expect(reduce(checking, { type: 'fail', problem: 'signature-refused' }).step).toEqual({ kind: 'choose', notice: 'signature-refused' })
    expect(reduce(checking, { type: 'fail', problem: 'network' }).step).toEqual({ kind: 'choose', notice: 'network' })
  })

  it('reports a wallet that shares no account', () => {
    const connecting = run([{ type: 'connect', walletId: wallet.id }], listed)
    expect(reduce(connecting, { type: 'accounts', accounts: [] }).step).toEqual({ kind: 'choose', notice: 'no-account' })
  })
})

describe('the provider’s answers in words', () => {
  // One row for each code the provider's routes can return (crates/wallet-oidc/src/routes/signin.rs and authz.rs), and the statuses without one.
  it.each([
    ['challenge', 400, 'unsupported_chain', 'chain-refused'],
    ['challenge', 400, 'invalid_address', 'address-refused'],
    ['challenge', 400, 'invalid_client', 'request-refused'],
    ['challenge', 400, 'invalid_redirect_uri', 'request-refused'],
    ['challenge', 400, 'invalid_scope', 'request-refused'],
    ['challenge', 400, 'invalid_request', 'request-refused'],
    ['challenge', 400, 'unsupported_response_type', 'request-refused'],
    ['challenge', 400, 'login_required', 'request-refused'],
    ['challenge', 400, 'request_not_supported', 'request-refused'],
    ['challenge', 429, 'too_many_challenges', 'busy'],
    ['challenge', 429, 'too_many_requests', 'busy'],
    ['challenge', 500, 'server_error', 'server'],
    ['challenge', 503, '', 'server'],
    ['challenge', 504, 'timeout', 'server'],
    ['verify', 400, 'expired_challenge', 'timed-out'],
    ['verify', 400, 'invalid_challenge', 'challenge-used'],
    ['verify', 400, 'unsupported_scheme', 'unsupported-scheme'],
    ['verify', 400, 'invalid_signature', 'signature-refused'],
    ['verify', 400, 'invalid_request', 'signature-refused'],
    ['verify', 429, 'too_many_requests', 'busy'],
    ['verify', 500, 'server_error', 'server'],
  ] as const)('%s %i %s is %s', (stage, status, code, problem) => {
    expect(problemForApi(stage, { kind: 'refused', status, code })).toBe(problem)
  })

  it('says "network" when the provider could not be reached, at either call', () => {
    expect(problemForApi('challenge', { kind: 'unreachable' })).toBe('network')
    expect(problemForApi('verify', { kind: 'unreachable' })).toBe('network')
  })
})

// Wallets signal "the person said no" in different ways; none is standardised.
describe('the wallet’s errors in words', () => {
  it('knows a rejection by its code, its name or its message', () => {
    expect(isRejection({ code: 4001 })).toBe(true)
    expect(isRejection({ code: 'ACTION_REJECTED' })).toBe(true)
    expect(isRejection({ name: 'UserRejectedRequestError' })).toBe(true)
    for (const message of ['User rejected the request', 'Request declined', 'denied by user', 'The user cancelled', 'Request was refused', 'Popup closed']) {
      expect(isRejection(new Error(message)), message).toBe(true)
    }
  })

  it('does not take another failure for a rejection', () => {
    for (const error of [new Error('The wallet is locked'), new Error('Network error'), { code: 500 }, 'text', null, undefined, 42]) {
      expect(isRejection(error), String(error)).toBe(false)
    }
  })

  it('maps to declined and to wallet-failed', () => {
    expect(problemForWalletError({ code: 4001 })).toBe('declined')
    expect(problemForWalletError(new Error('boom'))).toBe('wallet-failed')
  })
})

// The page tries the chains in the wallet's own order and only the Sui ones.
describe('suiChains', () => {
  it('keeps the Sui chains in the wallet’s order, once each', () => {
    expect(suiChains(['solana:mainnet', 'sui:testnet', 'sui:mainnet', 'sui:testnet', 'eip155:1'])).toEqual(['sui:testnet', 'sui:mainnet'])
  })

  it('has none for an account with no Sui chain, and ignores a bare namespace', () => {
    expect(suiChains([])).toEqual([])
    expect(suiChains(['solana:mainnet', 'sui:'])).toEqual([])
  })
})
