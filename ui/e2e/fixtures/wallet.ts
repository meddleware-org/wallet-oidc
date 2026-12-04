// A mock Wallet Standard wallet for the browser tests, registered the way a real wallet extension registers: through the standard
// `wallet-standard:register-wallet` event (and again when the page announces `wallet-standard:app-ready`), so the page's own discovery
// runs unchanged. It lives in the test, injected before the page's scripts run; nothing of it is in the built page.
//
// The wallet signs for real in the only way a test needs: its "signature" is `SIGNATURE_PREFIX` plus the base64 of the exact bytes it was
// asked to sign, and the stub provider recomputes that from the message it issued. A page that changed a byte would be refused.
//
// `installWallets` takes plain data (functions cannot cross into the page), so a wallet's behaviour is a few named options.

import type { Page } from '@playwright/test'
import { SIGNATURE_PREFIX } from './stub.ts'

/** How a wallet's connect or sign step behaves. */
export type Behaviour = 'ok' | 'reject' | 'fail' | 'hold'

/** One mock wallet. */
export interface MockWallet {
  /** The name in the wallet list. */
  name: string
  /** The addresses it shares on connect (one account each). */
  accounts?: string[]
  /** The chains it and its accounts support, in its own order. */
  chains?: string[]
  /** The features it offers; leave one out to test a wallet the page must not list. */
  features?: string[]
  /** What connecting does: `reject` (the person says no), `fail` (an unexpected error) or `hold` (wait until `__release()`). */
  connect?: Behaviour
  /** What signing does, as for `connect`. */
  sign?: Behaviour
  /** Register after the page has loaded, when the test calls `window.__registerLater()` (a slow extension). */
  late?: boolean
  /** Give the wallet this icon instead of the built-in one (a `data:` address); used to test an icon the page must refuse. */
  icon?: string
}

/** What the wallet was asked to sign: the chain, the account's address and the exact text it decoded from the bytes. */
export interface Signed {
  /** The chain id the page passed. */
  chain: string | undefined
  /** The account's address. */
  address: string
  /** The text the bytes decode to. */
  text: string
}

/** An address that looks like a Sui address. */
export const ADDRESS = `0x${'ab12'.repeat(16)}`
/** A second one. */
export const ADDRESS_2 = `0x${'cd34'.repeat(16)}`

/** The default wallet: one account, testnet before mainnet, both features. */
export const DEFAULT_WALLET: MockWallet = { name: 'Test Wallet', accounts: [ADDRESS], chains: ['sui:testnet', 'sui:mainnet'] }

/**
 * Registers mock wallets in the page before any of its scripts run. The page also gets `window.__release()` (lets a held connect or
 * sign continue) and `window.__registerLater()` (registers the wallets marked `late`), for the tests to call.
 * @param page - the page
 * @param wallets - the wallets to register; none means a page with no wallet
 * @returns the list that fills with every sign request, in order
 */
export async function installWallets(page: Page, wallets: MockWallet[] = [DEFAULT_WALLET]): Promise<Signed[]> {
  // What each sign request carried, recorded in Node so it survives the page's navigation at the end of a sign-in.
  const signs: Signed[] = []
  await page.exposeFunction('__recordSign', (entry: Signed) => signs.push(entry))
  await page.addInitScript(
    ({ wallets: list, prefix }) => {
      const w = window as unknown as Record<string, unknown>
      /** Resolvers of held calls. */
      const waiting: Array<() => void> = []
      w.__release = () => {
        for (const resolve of waiting.splice(0)) resolve()
      }
      /** A one-pixel PNG, so the list has an icon to draw. */
      const png = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='
      /** The error a wallet gives when the person says no. */
      const rejection = () => Object.assign(new Error('User rejected the request'), { name: 'UserRejectedRequestError', code: 4001 })
      /** Waits, or fails, or passes, as the behaviour says. */
      const behave = async (how: string | undefined) => {
        if (how === 'reject') throw rejection()
        if (how === 'fail') throw new Error('The wallet is locked')
        if (how === 'hold') await new Promise<void>((resolve) => waiting.push(resolve))
      }
      /** The registrations to run later. */
      const later: Array<() => void> = []
      for (const spec of list) {
        const chains = spec.chains ?? ['sui:testnet', 'sui:mainnet']
        const features = spec.features ?? ['standard:connect', 'sui:signPersonalMessage']
        const accounts = (spec.accounts ?? []).map((address: string) => ({ address, publicKey: new Uint8Array(32), chains, features: ['sui:signPersonalMessage'] }))
        const implemented: Record<string, unknown> = {
          'standard:connect': {
            version: '1.0.0',
            connect: async () => {
              await behave(spec.connect)
              return { accounts }
            },
          },
          'standard:events': { version: '1.0.0', on: () => () => {} },
          'sui:signPersonalMessage': {
            version: '1.1.0',
            signPersonalMessage: async (input: { message: Uint8Array; account: { address: string }; chain?: string }) => {
              ;(w.__recordSign as (entry: unknown) => void)({ chain: input.chain, address: input.account.address, text: new TextDecoder().decode(input.message) })
              await behave(spec.sign)
              const base64 = btoa(String.fromCharCode(...input.message))
              return { bytes: base64, signature: prefix + btoa(String.fromCharCode(...input.message)) }
            },
          },
        }
        const wallet = {
          version: '1.0.0',
          name: spec.name,
          icon: spec.icon ?? png,
          chains,
          accounts: [] as unknown[],
          features: Object.fromEntries(features.map((name: string) => [name, implemented[name] ?? { version: '1.0.0' }])),
        }
        // The Wallet Standard handshake: announce to an app that is already listening, and answer one that announces itself later.
        const register = () => {
          const callback = ({ register: add }: { register: (wallet: unknown) => void }) => add(wallet)
          window.dispatchEvent(new CustomEvent('wallet-standard:register-wallet', { detail: callback }))
          window.addEventListener('wallet-standard:app-ready', ((event: CustomEvent) => callback(event.detail)) as EventListener)
        }
        if (spec.late) later.push(register)
        else register()
      }
      w.__registerLater = () => {
        for (const register of later.splice(0)) register()
      }
    },
    { wallets, prefix: SIGNATURE_PREFIX },
  )
  return signs
}
