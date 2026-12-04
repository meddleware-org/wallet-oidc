// Unit tests for the Wallet Standard side: which wallets are listed, how their names and icons are made safe, and how connecting and
// signing call the wallet's own features.

import type { Wallet } from '@mysten/wallet-standard'
import { describe, expect, it } from 'vitest'
import { canSignIn, portsFrom } from '../src/wallets.ts'

/** A one-pixel PNG as a Wallet Standard icon. */
const PNG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='

/** What a fake wallet records. */
interface Seen {
  /** The inputs of each sign call. */
  sign: Array<{ message: Uint8Array; account: { address: string }; chain?: string }>
  /** How many times connect was called. */
  connects: number
}

/**
 * A fake wallet with the features the standard names.
 * @param over - members to replace (the name, the icon, the features, the accounts)
 * @param seen - where to record calls
 * @returns the wallet, typed as the standard's `Wallet`
 */
function fake(over: Record<string, unknown> = {}, seen: Seen = { sign: [], connects: 0 }): Wallet {
  const account = { address: '0xabc', chains: ['sui:testnet'], features: [], publicKey: new Uint8Array(32) }
  return {
    version: '1.0.0',
    name: 'Test Wallet',
    icon: PNG,
    chains: ['sui:testnet'],
    accounts: [],
    features: {
      'standard:connect': {
        version: '1.0.0',
        connect: async () => {
          seen.connects += 1
          return { accounts: [account] }
        },
      },
      'sui:signPersonalMessage': {
        version: '1.1.0',
        signPersonalMessage: async (input: Seen['sign'][number]) => {
          seen.sign.push(input)
          return { bytes: 'ignored', signature: 'c2ln' }
        },
      },
    },
    ...over,
  } as unknown as Wallet
}

describe('canSignIn', () => {
  it('needs both connecting and signing a personal message', () => {
    expect(canSignIn(fake())).toBe(true)
    expect(canSignIn(fake({ features: { 'standard:connect': {} } }))).toBe(false)
    expect(canSignIn(fake({ features: { 'sui:signPersonalMessage': {} } }))).toBe(false)
    expect(canSignIn(fake({ features: {} }))).toBe(false)
  })

  it('does not accept a wallet that can only sign transactions', () => {
    expect(canSignIn(fake({ features: { 'standard:connect': {}, 'sui:signTransaction': {} } }))).toBe(false)
  })
})

describe('portsFrom', () => {
  it('lists only the wallets that can sign in', () => {
    const ports = portsFrom([fake({ name: 'A' }), fake({ name: 'B', features: { 'standard:connect': {} } }), fake({ name: 'C' })])
    expect(ports.map((p) => p.info.name)).toEqual(['A', 'C'])
  })

  it('keeps two wallets with one name apart', () => {
    const ports = portsFrom([fake({ name: 'Same' }), fake({ name: 'Same' })])
    expect(ports.map((p) => p.info.id)).toEqual(['Same', 'Same (2)'])
  })

  it('cuts a very long name, and gives an empty one a name', () => {
    const [long, empty] = portsFrom([fake({ name: 'x'.repeat(500) }), fake({ name: '   ' })])
    expect(long?.info.name).toHaveLength(60)
    expect(empty?.info.name).toBe('Unnamed wallet')
  })

  it('draws only icons that are base64 data images', () => {
    const icons = ['https://evil.example.net/i.png', 'javascript:alert(1)', 'data:text/html;base64,PHNjcmlwdD4=', `${PNG}"onerror="x`, '', undefined, 42]
    for (const icon of icons) expect(portsFrom([fake({ icon })])[0]?.info.icon, String(icon)).toBeNull()
    expect(portsFrom([fake()])[0]?.info.icon).toBe(PNG)
    expect(portsFrom([fake({ icon: 'data:image/svg+xml;base64,PHN2Zy8+' })])[0]?.info.icon).toContain('svg+xml')
  })

  it('connects through the standard feature and returns the accounts the wallet shared', async () => {
    const seen: Seen = { sign: [], connects: 0 }
    const accounts = await portsFrom([fake({}, seen)])[0]?.connect()
    expect(seen.connects).toBe(1)
    expect(accounts?.map((a) => [a.address, a.chains])).toEqual([['0xabc', ['sui:testnet']]])
  })

  it('falls back to the wallet’s own account list when connect returns none', async () => {
    const own = { address: '0xdef', chains: ['sui:mainnet'], features: [], publicKey: new Uint8Array(32) }
    const wallet = fake({ accounts: [own] })
    ;(wallet.features as Record<string, { connect?: () => Promise<{ accounts: unknown[] }> }>)['standard:connect']!.connect = async () => ({ accounts: [] })
    const accounts = await portsFrom([wallet])[0]?.connect()
    expect(accounts?.map((a) => a.address)).toEqual(['0xdef'])
  })

  it('signs the bytes it is given, for the account and chain it is given, and returns the wallet’s signature', async () => {
    const seen: Seen = { sign: [], connects: 0 }
    const [account] = (await portsFrom([fake({}, seen)])[0]?.connect()) ?? []
    const bytes = new TextEncoder().encode('the message')
    expect(await account?.sign('sui:mainnet', bytes)).toBe('c2ln')
    expect(seen.sign).toHaveLength(1)
    expect(seen.sign[0]?.message).toBe(bytes)
    expect(seen.sign[0]?.chain).toBe('sui:mainnet')
    expect(seen.sign[0]?.account.address).toBe('0xabc')
  })

  it('passes a rejection from the wallet on, for the flow to put into words', async () => {
    const wallet = fake()
    ;(wallet.features as Record<string, { connect?: () => Promise<never> }>)['standard:connect']!.connect = async () => {
      throw Object.assign(new Error('nope'), { code: 4001 })
    }
    await expect(portsFrom([wallet])[0]?.connect()).rejects.toMatchObject({ code: 4001 })
  })
})
