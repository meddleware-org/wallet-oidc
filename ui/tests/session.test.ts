// Unit tests for the session: the work behind the buttons, run against fake wallets and a fake provider, so every failure the page can
// meet is driven and its words checked, without a browser. The browser tests (e2e/) cover the same flow against the built page.

import { describe, expect, it } from 'vitest'
import type { ProblemId } from '../src/copy.ts'
import type { State } from '../src/flow.ts'
import { readParams } from '../src/params.ts'
import { createSession, SETTLE_MS } from '../src/session.ts'
import type { AccountPort, ApiResult, Env, WalletPort } from '../src/session.ts'

/** The request the page was opened with. */
const PARAMS = readParams(
  'client_id=app&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&response_type=code&scope=openid&state=s-1&nonce=n-1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256',
)
/** The full address of the first account. */
const ADDRESS = `0x${'ab12'.repeat(16)}`
/** The full address of the second account. */
const ADDRESS_2 = `0x${'cd34'.repeat(16)}`
/** The text the fake provider issues. */
const MESSAGE = 'login.example.org wants you to sign in with your Sui account:\n0xabc\n\nSign in.'
/** The signature the fake wallet returns. */
const SIGNATURE = 'c2lnbmF0dXJlLWJ5dGVz'
/** The challenge id the fake provider issues. */
const CHALLENGE_ID = '0123456789abcdef0123456789abcdef'
/** The address the provider's good answer sends the browser to. */
const REDIRECT = 'https://app.example.org/callback?code=abc&state=s-1&iss=https%3A%2F%2Flogin.example.org'

/** What the fakes record. */
interface Calls {
  /** Every post, in order. */
  posts: Array<{ path: string; body: Record<string, unknown> }>
  /** What each sign call was given. */
  signs: Array<{ chain: string; bytes: Uint8Array }>
  /** The addresses the browser was sent to. */
  assigned: string[]
  /** The timer callbacks not yet run. */
  timers: Array<() => void>
  /** The wallet-change listeners. */
  listeners: Array<() => void>
}

/** How a fake wallet behaves. */
interface Wallet {
  /** What its accounts are (address and chains). */
  accounts?: Array<{ address: string; chains: string[] }>
  /** What connecting throws, if anything. */
  connectError?: unknown
  /** What signing throws, if anything. */
  signError?: unknown
  /** What signing returns. */
  signature?: unknown
}

/**
 * Builds the fakes for a session.
 * @param options - the wallets (default one good wallet) and the provider's answers by path, as a function of the body
 * @returns the environment and what it records
 */
function fakes(options: { wallets?: Wallet[]; answer?: (path: string, body: Record<string, unknown>) => ApiResult } = {}): { env: Env; calls: Calls; list: WalletPort[] } {
  const calls: Calls = { posts: [], signs: [], assigned: [], timers: [], listeners: [] }
  const specs = options.wallets ?? [{ accounts: [{ address: ADDRESS, chains: ['sui:testnet', 'sui:mainnet'] }] }]
  const list: WalletPort[] = specs.map((spec, index) => ({
    info: { id: `Wallet ${index + 1}`, name: `Wallet ${index + 1}`, icon: null },
    async connect() {
      if (spec.connectError !== undefined) throw spec.connectError
      return (spec.accounts ?? []).map((account): AccountPort => ({
        address: account.address,
        chains: account.chains,
        async sign(chain, bytes) {
          calls.signs.push({ chain, bytes })
          if (spec.signError !== undefined) throw spec.signError
          return (spec.signature ?? SIGNATURE) as string
        },
      }))
    },
  }))
  /** The provider: a good challenge for `sui:mainnet` only, and a good redirect. */
  const provider = (path: string, body: Record<string, unknown>): ApiResult => {
    if (path === '/challenge') {
      return body.chain === 'sui:mainnet'
        ? { kind: 'ok', body: { message: MESSAGE, challenge_id: CHALLENGE_ID, expires_at: '2026-12-04T10:05:00Z' } }
        : { kind: 'refused', status: 400, code: 'unsupported_chain' }
    }
    return { kind: 'ok', body: { redirect: REDIRECT } }
  }
  const env: Env = {
    wallets: () => list,
    onWalletsChange(listener) {
      calls.listeners.push(listener)
      return () => undefined
    },
    async post(path, body) {
      const record = body as Record<string, unknown>
      calls.posts.push({ path, body: record })
      return (options.answer ?? provider)(path, record)
    },
    assign: (url) => calls.assigned.push(url),
    later: (_ms, fn) => calls.timers.push(fn),
  }
  return { env, calls, list }
}

/**
 * Starts a session over the fakes and records every state it reports.
 * @param options - as for `fakes`
 * @returns the session, the recorded states, and the fakes
 */
function start(options: Parameters<typeof fakes>[0] = {}) {
  const made = fakes(options)
  const states: State[] = []
  const session = createSession(PARAMS, made.env, (state) => states.push(state))
  session.start()
  return { session, states, ...made }
}

/** The notice or the problem at the end, whichever the step carries. */
function problemOf(state: State): ProblemId | null {
  const { step } = state
  if (step.kind === 'stopped') return step.problem
  return step.kind === 'choose' || step.kind === 'review' ? step.notice : null
}

describe('starting', () => {
  it('lists the wallets, listens for new ones and settles after a short wait', () => {
    const { session, calls } = start()
    expect(session.state().wallets.map((w) => w.name)).toEqual(['Wallet 1'])
    expect(session.state().settled).toBe(false)
    expect(calls.listeners).toHaveLength(1)
    calls.timers.forEach((run) => run())
    expect(session.state().settled).toBe(true)
    expect(SETTLE_MS).toBeGreaterThan(0)
  })

  it('lists a wallet that appears later', () => {
    const { session, calls, list } = start({ wallets: [] })
    expect(session.state().wallets).toEqual([])
    list.push({ info: { id: 'Late', name: 'Late', icon: null }, connect: async () => [] })
    calls.listeners.forEach((listener) => listener())
    expect(session.state().wallets.map((w) => w.name)).toEqual(['Late'])
  })

  it('stops at once, and does nothing, when the address had no request', () => {
    const made = fakes()
    const session = createSession(null, made.env, () => undefined)
    session.start()
    expect(problemOf(session.state())).toBe('missing-request')
    return session.connect('Wallet 1').then(() => expect(made.calls.posts).toEqual([]))
  })
})

describe('a good sign-in', () => {
  it('connects, asks for the message, waits for the second press, signs the exact bytes, and sends the browser on', async () => {
    const { session, calls } = start()
    await session.connect('Wallet 1')
    expect(session.state().step).toMatchObject({ kind: 'review', message: MESSAGE, address: '0xab12…ab12' })
    // Testnet was tried first and refused; mainnet worked. The wallet has not signed anything yet.
    expect(calls.posts.map((p) => p.body.chain)).toEqual(['sui:testnet', 'sui:mainnet'])
    expect(calls.signs).toEqual([])

    await session.sign()
    expect(calls.signs).toHaveLength(1)
    expect(calls.signs[0]?.chain).toBe('sui:mainnet')
    expect(Buffer.from(calls.signs[0]?.bytes ?? []).toString('utf8')).toBe(MESSAGE)
    expect(calls.posts.at(-1)).toEqual({ path: '/verify', body: { challenge_id: CHALLENGE_ID, signature: SIGNATURE } })
    expect(calls.assigned).toEqual([REDIRECT])
  })

  it('passes through exactly the members the provider expects in /challenge', async () => {
    const { session, calls } = start()
    await session.connect('Wallet 1')
    expect(calls.posts[0]).toEqual({
      path: '/challenge',
      body: {
        client_id: 'app', redirect_uri: 'https://app.example.org/callback', state: 's-1', nonce: 'n-1',
        code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256', response_type: 'code',
        scope: 'openid', chain: 'sui:testnet', address: ADDRESS,
      },
    })
  })

  it('walks through every step in order', async () => {
    const { session, states } = start()
    await session.connect('Wallet 1')
    await session.sign()
    const kinds = states.map((s) => s.step.kind).filter((kind, index, all) => kind !== all[index - 1])
    expect(kinds).toEqual(['choose', 'connecting', 'preparing', 'review', 'signing', 'checking', 'done'])
  })

  it('never puts the full address, the signature or the challenge id in a state it reports', async () => {
    const { session, states } = start()
    await session.connect('Wallet 1')
    await session.sign()
    for (const state of states) {
      const text = JSON.stringify(state)
      expect(text).not.toContain(ADDRESS)
      expect(text).not.toContain(SIGNATURE)
      expect(text).not.toContain(CHALLENGE_ID)
    }
  })

  it('lets the person choose among several accounts, and asks the provider only after they do', async () => {
    const { session, calls } = start({ wallets: [{ accounts: [{ address: ADDRESS, chains: ['sui:mainnet'] }, { address: ADDRESS_2, chains: ['sui:mainnet'] }] }] })
    await session.connect('Wallet 1')
    expect(session.state().step).toMatchObject({ kind: 'pick' })
    expect(calls.posts).toEqual([])
    await session.chooseAccount(1)
    expect(calls.posts.map((p) => p.body.address)).toEqual([ADDRESS_2])
    expect(session.state().step).toMatchObject({ kind: 'review', address: '0xcd34…cd34' })
  })

  it('ignores accounts that have no Sui chain', async () => {
    const { session, calls } = start({ wallets: [{ accounts: [{ address: 'So1ana', chains: ['solana:mainnet'] }, { address: ADDRESS, chains: ['sui:mainnet'] }] }] })
    await session.connect('Wallet 1')
    expect(calls.posts.map((p) => p.body.address)).toEqual([ADDRESS])
  })
})

describe('presses that do not fit', () => {
  it('ignores a second connect while the first is under way, and a connect for an unknown wallet', async () => {
    const { session, calls } = start()
    const first = session.connect('Wallet 1')
    await session.connect('Wallet 1')
    await session.connect('Nobody')
    await first
    expect(calls.posts.filter((p) => p.body.chain === 'sui:testnet')).toHaveLength(1)
  })

  it('ignores a sign before the review, a second sign, and a choice nobody offered', async () => {
    const { session, calls } = start()
    await session.sign()
    await session.chooseAccount(0)
    expect(calls.signs).toEqual([])
    await session.connect('Wallet 1')
    const first = session.sign()
    await session.sign()
    await first
    expect(calls.signs).toHaveLength(1)
  })

  it('forgets everything when the person goes back', async () => {
    const { session, calls } = start()
    await session.connect('Wallet 1')
    session.back()
    expect(session.state().step).toEqual({ kind: 'choose', notice: null })
    await session.sign()
    expect(calls.signs).toEqual([])
  })
})

describe('when the wallet says no or fails', () => {
  it('reports a declined connection and offers the list again', async () => {
    const { session } = start({ wallets: [{ connectError: Object.assign(new Error('User rejected the request'), { code: 4001 }) }] })
    await session.connect('Wallet 1')
    expect(problemOf(session.state())).toBe('declined')
    expect(session.state().step.kind).toBe('choose')
  })

  it('reports a declined signature and keeps the same message ready, then lets the person try again', async () => {
    const { session, calls } = start({ wallets: [{ accounts: [{ address: ADDRESS, chains: ['sui:mainnet'] }], signError: new Error('User rejected the request') }] })
    await session.connect('Wallet 1')
    await session.sign()
    expect(session.state().step).toMatchObject({ kind: 'review', message: MESSAGE, notice: 'declined' })
    expect(calls.posts.some((p) => p.path === '/verify')).toBe(false)
    await session.sign()
    expect(calls.signs).toHaveLength(2)
  })

  it('reports another wallet failure in other words', async () => {
    const { session } = start({ wallets: [{ connectError: new Error('The wallet is locked') }] })
    await session.connect('Wallet 1')
    expect(problemOf(session.state())).toBe('wallet-failed')
  })

  it('reports a wallet that returns no signature', async () => {
    const { session } = start({ wallets: [{ accounts: [{ address: ADDRESS, chains: ['sui:mainnet'] }], signature: '' }] })
    await session.connect('Wallet 1')
    await session.sign()
    expect(problemOf(session.state())).toBe('wallet-failed')
  })

  it('reports no account', async () => {
    const { session } = start({ wallets: [{ accounts: [] }] })
    await session.connect('Wallet 1')
    expect(problemOf(session.state())).toBe('no-account')
  })

  it('reports accounts that name no Sui network', async () => {
    const { session, calls } = start({ wallets: [{ accounts: [{ address: 'x', chains: ['solana:mainnet'] }] }] })
    await session.connect('Wallet 1')
    expect(problemOf(session.state())).toBe('no-network')
    expect(calls.posts).toEqual([])
  })
})

describe('when the provider says no', () => {
  /** Runs a sign-in whose provider answers as `answer` says, up to the point the answer decides. */
  const through = async (answer: (path: string, body: Record<string, unknown>) => ApiResult) => {
    const made = start({ answer })
    await made.session.connect('Wallet 1')
    if (made.session.state().step.kind === 'review') await made.session.sign()
    return made
  }
  /** A good challenge answer. */
  const good: ApiResult = { kind: 'ok', body: { message: MESSAGE, challenge_id: CHALLENGE_ID } }

  it.each([
    [{ kind: 'refused', status: 400, code: 'invalid_client' }, 'request-refused'],
    [{ kind: 'refused', status: 429, code: 'too_many_challenges' }, 'busy'],
    [{ kind: 'refused', status: 500, code: 'server_error' }, 'server'],
    [{ kind: 'refused', status: 400, code: 'invalid_address' }, 'address-refused'],
    [{ kind: 'unreachable' }, 'network'],
    [{ kind: 'ok', body: { unexpected: true } }, 'server'],
    [{ kind: 'ok', body: { message: '', challenge_id: CHALLENGE_ID } }, 'server'],
    [{ kind: 'ok', body: { message: MESSAGE, challenge_id: 7 } }, 'server'],
  ] as Array<[ApiResult, ProblemId]>)('answers /challenge with %j: %s', async (result, problem) => {
    const { session } = await through((path) => (path === '/challenge' ? result : good))
    expect(problemOf(session.state())).toBe(problem)
  })

  it('refuses a chain only after trying every chain the wallet offers', async () => {
    const { session, calls } = await through((path) => (path === '/challenge' ? { kind: 'refused', status: 400, code: 'unsupported_chain' } : good))
    expect(calls.posts.map((p) => p.body.chain)).toEqual(['sui:testnet', 'sui:mainnet'])
    expect(problemOf(session.state())).toBe('chain-refused')
    expect(session.state().step.kind).toBe('choose')
  })

  it.each([
    [{ kind: 'refused', status: 400, code: 'expired_challenge' }, 'timed-out'],
    [{ kind: 'refused', status: 400, code: 'invalid_challenge' }, 'challenge-used'],
    [{ kind: 'refused', status: 400, code: 'unsupported_scheme' }, 'unsupported-scheme'],
    [{ kind: 'refused', status: 400, code: 'invalid_signature' }, 'signature-refused'],
    [{ kind: 'refused', status: 500, code: 'server_error' }, 'server'],
    [{ kind: 'unreachable' }, 'network'],
  ] as Array<[ApiResult, ProblemId]>)('answers /verify with %j: %s', async (result, problem) => {
    const { session, calls } = await through((path, body) => (path === '/verify' ? result : body.chain === 'sui:mainnet' ? good : { kind: 'refused', status: 400, code: 'unsupported_chain' }))
    expect(problemOf(session.state())).toBe(problem)
    expect(calls.assigned).toEqual([])
  })

  it('spends the attempt once the provider has the signature, so another press cannot reuse it', async () => {
    const { session, calls } = await through((path, body) => (path === '/verify' ? { kind: 'refused', status: 400, code: 'invalid_signature' } : body.chain === 'sui:mainnet' ? good : { kind: 'refused', status: 400, code: 'unsupported_chain' }))
    await session.sign()
    expect(calls.posts.filter((p) => p.path === '/verify')).toHaveLength(1)
  })
})

describe('the end of the sign-in', () => {
  /** A provider whose /verify answers with `body`. */
  const ending = (body: unknown) => (path: string, request: Record<string, unknown>): ApiResult =>
    path === '/verify'
      ? { kind: 'ok', body: body as object }
      : request.chain === 'sui:mainnet'
        ? { kind: 'ok', body: { message: MESSAGE, challenge_id: CHALLENGE_ID } }
        : { kind: 'refused', status: 400, code: 'unsupported_chain' }

  it.each([
    ['another site', { redirect: 'https://evil.example.net/callback?code=1' }],
    ['a look-alike site', { redirect: 'https://app.example.org.evil.example.net/callback' }],
    ['a script address', { redirect: 'javascript:alert(1)' }],
    ['a relative address', { redirect: '/callback?code=1' }],
    ['no address', {}],
    ['an address that is not text', { redirect: 42 }],
  ])('refuses %s', async (_name, body) => {
    const made = start({ answer: ending(body) })
    await made.session.connect('Wallet 1')
    await made.session.sign()
    expect(problemOf(made.session.state())).toBe('unsafe-redirect')
    expect(made.calls.assigned).toEqual([])
  })

  it('goes to the address on the redirect URI’s own origin, once', async () => {
    const made = start({ answer: ending({ redirect: 'https://app.example.org/callback?code=zzz&state=s-1&iss=https%3A%2F%2Flogin.example.org' }) })
    await made.session.connect('Wallet 1')
    await made.session.sign()
    expect(made.calls.assigned).toEqual(['https://app.example.org/callback?code=zzz&state=s-1&iss=https%3A%2F%2Flogin.example.org'])
    expect(made.session.state().step.kind).toBe('done')
  })
})
