// Helpers shared by the browser tests: the address of the page for a request, the routes that keep a run offline and catch the
// redirect, and the watcher that fails a test on a policy violation or a script error.

import { expect } from '@playwright/test'
import type { Page } from '@playwright/test'
import { installWallets } from './fixtures/wallet.ts'
import type { MockWallet, Signed } from './fixtures/wallet.ts'
import { REGISTERED_REDIRECT } from './fixtures/stub.ts'

/** The state the test request carries (the provider echoes it back unchanged). */
export const STATE = 'state-0123456789abcdef'
/** The nonce. */
export const NONCE = 'nonce-0123456789abcdef'
/** A valid S256 challenge (43 characters of base64url). */
export const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'

/**
 * The address of the login page for a request, as the provider sends the browser to it after validating the request.
 * @param client - the stub scenario, which is the request's `client_id`
 * @param overrides - query values to replace; `null` removes one
 * @returns a path and query
 */
export function authorizeUrl(client = 'app', overrides: Record<string, string | null> = {}): string {
  const query: Record<string, string | null> = {
    client_id: client,
    redirect_uri: REGISTERED_REDIRECT,
    response_type: 'code',
    scope: 'openid',
    state: STATE,
    nonce: NONCE,
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    ...overrides,
  }
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) if (value !== null) search.set(key, value)
  return `/authorize?${search.toString()}`
}

/** What a test watches while the page runs. */
export interface Watch {
  /** Script errors, console messages about the policy, and `securitypolicyviolation` events, each as a line. */
  problems: string[]
  /** The addresses the page tried to navigate to outside the server (the redirect, or an attempt at a hostile one). */
  navigations: string[]
  /** What the mock wallet was asked to sign, in order (filled by `openLogin`). */
  signs: Signed[]
}

/**
 * Keeps a run offline and watches it: every request that leaves the server is refused (a navigation to the app's redirect address is
 * recorded and then refused, so the page stays where it is for the test to inspect), and script errors and policy violations are
 * collected. Call it before `page.goto`.
 * @param page - the page
 * @returns what the page does that the test should check
 */
export async function watch(page: Page): Promise<Watch> {
  const seen: Watch = { problems: [], navigations: [], signs: [] }
  page.on('pageerror', (error) => seen.problems.push(`error: ${error.message}`))
  page.on('console', (message) => {
    if (/content security policy|refused to/i.test(message.text())) seen.problems.push(`policy: ${message.text()}`)
  })
  // Violation events come from the page itself, so they are caught in every browser, whatever its console says.
  await page.addInitScript(() => {
    const w = window as unknown as { __violations: string[] }
    w.__violations = []
    document.addEventListener('securitypolicyviolation', (event) => w.__violations.push(`${event.violatedDirective}: ${event.blockedURI}`))
  })
  await page.route(/^https?:\/\/(?!(localhost|127\.0\.0\.1)[:/])/, (route) => {
    const request = route.request()
    if (request.isNavigationRequest()) seen.navigations.push(request.url())
    return route.abort()
  })
  return seen
}

/**
 * Fails when the page reported a policy violation or a script error.
 * @param page - the page
 * @param seen - the watcher from `watch`
 */
export async function expectNoProblems(page: Page, seen: Watch): Promise<void> {
  const violations = await page.evaluate(() => (window as unknown as { __violations?: string[] }).__violations ?? [])
  expect([...seen.problems, ...violations], 'script errors or content security policy violations').toEqual([])
}

/**
 * Opens the login page with wallets registered and the run watched.
 * @param page - the page
 * @param options - the stub scenario, query overrides and the wallets (none gives a page with no wallet)
 * @returns the watcher
 */
export async function openLogin(
  page: Page,
  options: { client?: string; query?: Record<string, string | null>; wallets?: MockWallet[]; path?: string } = {},
): Promise<Watch> {
  const seen = await watch(page)
  seen.signs = await installWallets(page, options.wallets)
  await page.goto(options.path ?? authorizeUrl(options.client, options.query))
  // The first moments are "looking for wallets"; the settled page is what the tests judge.
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  return seen
}
