// The Wallet Standard side: which registered wallets can sign in here, and how to connect one and have it sign a personal message.
//
// The page talks to the Wallet Standard directly (`@wallet-standard/app` finds the wallets that register themselves; the types come
// from `@mysten/wallet-standard` and are erased at build time). It does not use the platform's Vue wallet adapter: this is one small
// page with no framework.
//
// A wallet is listed only when it offers both `standard:connect` and `sui:signPersonalMessage`; a wallet that cannot sign a message
// cannot sign in, so showing it would only lead to a dead end.

import type { StandardConnectFeature, SuiSignPersonalMessageFeature, Wallet, WalletAccount } from '@mysten/wallet-standard'
import { getWallets } from '@wallet-standard/app'
import type { WalletInfo } from './flow.ts'
import type { AccountPort, Env, WalletPort } from './session.ts'

/** The feature name for connecting. */
const CONNECT = 'standard:connect'
/** The feature name for signing a personal message. */
const SIGN = 'sui:signPersonalMessage'
/** The longest wallet name shown (a longer one is cut, so a hostile name cannot flood the page). */
const MAX_NAME = 60
/** An icon the page will draw: a base64 `data:` image of a kind the Wallet Standard allows. Anything else is not shown. */
const SAFE_ICON = /^data:image\/(?:svg\+xml|webp|png|gif);base64,[A-Za-z0-9+/=]+$/

/**
 * Whether a wallet can sign in here.
 * @param wallet - a registered wallet
 * @returns `true` when it offers both features
 */
export function canSignIn(wallet: Wallet): boolean {
  return CONNECT in wallet.features && SIGN in wallet.features
}

/**
 * The name shown for a wallet: its own, cut to a sensible length and never empty.
 * @param wallet - a wallet
 * @returns the name to show
 */
function nameOf(wallet: Wallet): string {
  const name = String(wallet.name ?? '').trim().slice(0, MAX_NAME)
  return name === '' ? 'Unnamed wallet' : name
}

/**
 * Wraps one account of a connected wallet.
 * @param wallet - the wallet
 * @param account - the account it shared
 * @returns the account, able to sign
 */
function accountPort(wallet: Wallet, account: WalletAccount): AccountPort {
  return {
    address: account.address,
    chains: account.chains,
    async sign(chain, bytes) {
      const feature = (wallet.features as unknown as SuiSignPersonalMessageFeature)[SIGN]
      const signed = await feature.signPersonalMessage({ message: bytes, account, chain: chain as `${string}:${string}` })
      return signed.signature
    },
  }
}

/**
 * Wraps registered wallets as the session's ports. Ids are made unique, so two wallets with one name stay apart.
 * @param wallets - the registered wallets
 * @returns one port for each wallet that can sign in
 */
export function portsFrom(wallets: readonly Wallet[]): WalletPort[] {
  const seen = new Map<string, number>()
  return wallets.filter(canSignIn).map((wallet) => {
    const name = nameOf(wallet)
    const count = (seen.get(name) ?? 0) + 1
    seen.set(name, count)
    const icon = typeof wallet.icon === 'string' && SAFE_ICON.test(wallet.icon) ? wallet.icon : null
    const info: WalletInfo = { id: count === 1 ? name : `${name} (${count})`, name, icon }
    return {
      info,
      async connect() {
        const feature = (wallet.features as unknown as StandardConnectFeature)[CONNECT]
        const { accounts } = await feature.connect()
        // Some wallets hand the accounts back only on the wallet object, so that is the fallback.
        const shared = accounts.length > 0 ? accounts : wallet.accounts
        return shared.map((account) => accountPort(wallet, account))
      },
    }
  })
}

/**
 * The wallet half of the browser's `Env`: the wallets that register through the Wallet Standard, now and later.
 * @returns the two wallet functions of `Env`
 */
export function standardWallets(): Pick<Env, 'wallets' | 'onWalletsChange'> {
  const registry = getWallets()
  return {
    wallets: () => portsFrom(registry.get()),
    onWalletsChange(listener) {
      const offRegister = registry.on('register', listener)
      const offUnregister = registry.on('unregister', listener)
      return () => {
        offRegister()
        offUnregister()
      }
    },
  }
}
