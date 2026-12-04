// The shared accessibility sweep (WCAG 2.2 AA and the fleet's AAA contrast rule in light and dark, reflow at 320 px, 200% text, forced
// colours, reduced motion, and the keyboard pass) over every state a person can reach: each step of the flow, a problem notice, a stop.
//
// Playwright's own `addStyleTag` (used by the 200% text check) inserts an inline style, which the page's policy rightly refuses, so this
// file lets the browser ignore the policy. The policy itself is enforced in every other spec, where a violation fails the test.

import { expect, test } from '@playwright/test'
import { defineA11ySuite } from '@meddleware/frontend-config/a11y'
import { ADDRESS, ADDRESS_2, DEFAULT_WALLET } from './fixtures/wallet.ts'
import { openLogin } from './helpers.ts'

test.use({ bypassCSP: true })

// One entry per state a person can reach; each opens the page and waits for the state's own words.
defineA11ySuite(
  {
    // The wallet list.
    'choose a wallet': async (page) => {
      await openLogin(page)
      await expect(page.getByRole('button', { name: 'Connect Test Wallet' })).toBeVisible()
    },
    // The first moments, before a wallet has announced itself.
    'no wallet found': async (page) => {
      await openLogin(page, { wallets: [] })
      await expect(page.getByText('No Sui wallet found.')).toBeVisible()
    },
    // A wallet that shares several accounts.
    'choose an account': async (page) => {
      await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, accounts: [ADDRESS, ADDRESS_2], chains: ['sui:mainnet'] }] })
      await page.getByRole('button', { name: 'Connect Test Wallet' }).click()
      await expect(page.getByRole('heading', { level: 2, name: 'Choose an account' })).toBeVisible()
    },
    // The message, open, before the wallet is asked.
    'review the message': async (page) => {
      await openLogin(page)
      await page.getByRole('button', { name: 'Connect Test Wallet' }).click()
      await expect(page.getByRole('heading', { level: 2, name: 'Check the message, then sign in' })).toBeVisible()
    },
    // A problem the person can fix, shown with the list again.
    'a problem notice': async (page) => {
      await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, connect: 'reject' }] })
      await page.getByRole('button', { name: 'Connect Test Wallet' }).click()
      await expect(page.getByRole('status')).toContainText('You declined the request in your wallet.')
    },
    // A problem that ends the attempt: nothing to press.
    'a stop': async (page) => {
      await openLogin(page, { path: '/ui/' })
      await expect(page.getByRole('status')).toContainText('This page was opened without a sign-in request.')
    },
    // The wallet's prompt is open: every button is disabled and the status says what is happening.
    'waiting for the wallet': async (page) => {
      await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, connect: 'hold' }] })
      await page.getByRole('button', { name: 'Connect Test Wallet' }).click()
      await expect(page.getByRole('status')).toContainText('Waiting for Test Wallet.')
    },
  },
  // The states with nothing to operate (a stop, a wait, an empty list) skip the keyboard pass: they have no control to reach.
  { aaa: 'gate', noKeyboard: ['no wallet found', 'a stop', 'waiting for the wallet'] },
)
