// The sign-in flow in real browsers, against the built page with the provider's headers and the stub endpoints: the happy path with
// the exact bodies posted, and every way it can fail, each in the words the person reads. The mock wallet is registered through the
// Wallet Standard's own event, as an extension would.

import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { ADDRESS, ADDRESS_2, DEFAULT_WALLET } from './fixtures/wallet.ts'
import { expectedSignature, ISSUER, REGISTERED_REDIRECT } from './fixtures/stub.ts'
import { CHALLENGE, expectNoProblems, NONCE, openLogin, STATE } from './helpers.ts'

/** The wallet's connect button. */
const connectButton = (page: Page) => page.getByRole('button', { name: 'Connect Test Wallet' })
/** The Sign in button of the review step. */
const signButton = (page: Page) => page.getByRole('button', { name: 'Sign in', exact: true })
/** The live region. */
const status = (page: Page) => page.getByRole('status')
/** The review step's heading. */
const reviewHeading = (page: Page) => page.getByRole('heading', { level: 2, name: 'Check the message, then sign in' })

/**
 * Records the JSON bodies the page posts to the provider, in order.
 * @param page - the page
 * @returns the bodies, filled as requests happen
 */
function recordPosts(page: Page): { challenge: Record<string, unknown>[]; verify: Record<string, unknown>[] } {
  const posts = { challenge: [] as Record<string, unknown>[], verify: [] as Record<string, unknown>[] }
  page.on('request', (request) => {
    if (request.method() !== 'POST') return
    const path = new URL(request.url()).pathname
    if (path === '/challenge') posts.challenge.push(request.postDataJSON())
    if (path === '/verify') posts.verify.push(request.postDataJSON())
  })
  return posts
}

// The good paths: what is posted, in what order, and what the browser does at the end.
test.describe('signing in', () => {
  test('connects, shows the message, signs on a second press and lands on the redirect address', async ({ page }) => {
    const seen = await openLogin(page)
    const posts = recordPosts(page)
    // The app's redirect address answers, so the browser can arrive there.
    await page.route('https://app.example.org/**', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<title>App</title><h1>The app</h1>' }))

    await expect(page.getByRole('heading', { level: 1, name: 'Sign in with your wallet' })).toBeVisible()
    await connectButton(page).click()
    await expect(reviewHeading(page)).toBeVisible()

    // The wallet's networks were tried in its own order: testnet is refused by this provider, mainnet accepted.
    const common = { client_id: 'app', redirect_uri: REGISTERED_REDIRECT, state: STATE, nonce: NONCE, code_challenge: CHALLENGE, code_challenge_method: 'S256', response_type: 'code', scope: 'openid', address: ADDRESS }
    expect(posts.challenge).toEqual([{ ...common, chain: 'sui:testnet' }, { ...common, chain: 'sui:mainnet' }])

    // The exact text is on the page, in an open details element, and the wallet has not been asked to sign it yet.
    const details = page.locator('details')
    await expect(details).toHaveJSProperty('open', true)
    await expect(details.locator('summary')).toHaveText('What am I signing?')
    const message = await details.locator('pre').innerText()
    expect(message).toContain('login.example.org wants you to sign in with your Sui account:')
    expect(message).toContain('Chain ID: sui:mainnet')
    expect(seen.signs, 'the wallet must not be asked before the second press').toEqual([])
    expect(posts.verify).toEqual([])

    // The second press: the wallet signs the message's exact bytes, and the page posts only the challenge id and the signature.
    await signButton(page).click()
    await page.waitForURL(/^https:\/\/app\.example\.org\/callback\?/)
    expect(posts.verify).toHaveLength(1)
    expect(Object.keys(posts.verify[0] ?? {}).sort()).toEqual(['challenge_id', 'signature'])
    expect(posts.verify[0]?.challenge_id).toMatch(/^[0-9a-f]{32}$/)
    expect(posts.verify[0]?.signature).toBe(expectedSignature(message))
    expect(seen.signs).toEqual([{ chain: 'sui:mainnet', address: ADDRESS, text: message }])

    // The redirect carries the code, the state and the issuer exactly as the provider returned them.
    const landed = new URL(page.url())
    expect(`${landed.origin}${landed.pathname}`).toBe(REGISTERED_REDIRECT)
    expect(landed.searchParams.get('code')).toMatch(/^code-\d+$/)
    expect(landed.searchParams.get('state')).toBe(STATE)
    expect(landed.searchParams.get('iss')).toBe(ISSUER)
    expect([...landed.searchParams.keys()].sort()).toEqual(['code', 'iss', 'state'])
    expect(seen.navigations).toEqual([])
  })

  test('works from the keyboard alone and ends with no policy violation', async ({ page }) => {
    const seen = await openLogin(page)
    await page.route('https://app.example.org/**', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<title>App</title><h1>The app</h1>' }))
    await expect(connectButton(page)).toBeVisible()
    // The wallet button is the first stop on the page.
    await page.keyboard.press('Tab')
    await expect(connectButton(page)).toBeFocused()
    await page.keyboard.press('Enter')
    // Focus follows to the new step's heading, so a keyboard or screen-reader user starts reading at the message.
    await expect(reviewHeading(page)).toBeFocused()
    // Then the details summary, then the Sign in button.
    await page.keyboard.press('Tab')
    await expect(page.locator('summary')).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(signButton(page)).toBeFocused()
    await expectNoProblems(page, seen)
    await page.keyboard.press('Enter')
    await page.waitForURL(/^https:\/\/app\.example\.org\/callback\?/)
  })

  test('offers a choice only when the wallet shares several accounts, and signs for the one chosen', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, accounts: [ADDRESS, ADDRESS_2], chains: ['sui:mainnet'] }] })
    const posts = recordPosts(page)
    await connectButton(page).click()
    await expect(page.getByRole('heading', { level: 2, name: 'Choose an account' })).toBeVisible()
    const choice = page.getByRole('combobox', { name: 'Account' })
    await expect(choice.locator('option')).toHaveText(['Account 1: 0xab12…ab12', 'Account 2: 0xcd34…cd34'])
    expect(posts.challenge, 'nothing is asked of the provider before the account is chosen').toEqual([])
    await choice.selectOption({ label: 'Account 2: 0xcd34…cd34' })
    await page.getByRole('button', { name: 'Use this account' }).click()
    await expect(reviewHeading(page)).toBeVisible()
    expect(posts.challenge.map((body) => body.address)).toEqual([ADDRESS_2])
    // The full address is in the message (it is the signed text), and only the short one is anywhere else.
    await expect(page.locator('pre')).toContainText(ADDRESS_2)
    await expect(page.getByText('You are signing in as 0xcd34…cd34.')).toBeVisible()
  })

  test('lists only wallets that can sign a message', async ({ page }) => {
    await openLogin(page, { wallets: [{ name: 'Read Only Wallet', features: ['standard:connect'], accounts: [ADDRESS] }, DEFAULT_WALLET] })
    await expect(page.getByRole('list', { name: 'Wallets found in this browser' }).getByRole('button')).toHaveText(['Connect Test Wallet'])
  })

  test('says so when no wallet offers what it needs', async ({ page }) => {
    await openLogin(page, { wallets: [{ name: 'Read Only Wallet', features: ['standard:connect'], accounts: [ADDRESS] }] })
    await expect(page.getByText('No Sui wallet found. Install or unlock one, then reload this page.')).toBeVisible()
    await expect(page.getByRole('button')).toHaveCount(0)
  })

  test('lists a wallet that registers late', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, late: true }] })
    await expect(page.getByText('No Sui wallet found. Install or unlock one, then reload this page.')).toBeVisible()
    await page.evaluate(() => (window as unknown as { __registerLater: () => void }).__registerLater())
    await expect(connectButton(page)).toBeVisible()
    await expect(page.getByText('No Sui wallet found.')).toHaveCount(0)
  })

  test('shows wallet text as text and refuses an icon that is not a data image', async ({ page }) => {
    const seen = await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, name: '<img src=x onerror=alert(1)>', icon: 'https://evil.example.net/icon.png' }] })
    await expect(page.getByRole('button', { name: 'Connect <img src=x onerror=alert(1)>' })).toBeVisible()
    await expect(page.locator('main img')).toHaveCount(0)
    expect(seen.navigations).toEqual([])
    await expectNoProblems(page, seen)
  })

  test('shows a wallet icon that is a data image', async ({ page }) => {
    await openLogin(page)
    await expect(page.locator('main img.wallet-icon')).toHaveCount(1)
  })
})

// A disabled button and a sentence tell the person the page is waiting, and the second press must do nothing.
test.describe('while it waits', () => {
  test('disables the button and says what is happening, for the connection and for the signing', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, connect: 'hold', sign: 'hold' }] })
    await connectButton(page).click()
    await expect(connectButton(page)).toBeDisabled()
    await expect(status(page)).toHaveText('Waiting for Test Wallet. Approve the connection in your wallet.')
    await page.evaluate(() => (window as unknown as { __release: () => void }).__release())
    await expect(reviewHeading(page)).toBeVisible()
    await signButton(page).click()
    await expect(signButton(page)).toBeDisabled()
    await expect(page.getByRole('button', { name: 'Choose another wallet' })).toBeDisabled()
    await expect(status(page)).toHaveText('Waiting for your wallet. Approve the message there.')
    // The message stays on the page while the wallet asks, so the person can compare it.
    await expect(page.locator('pre')).toBeVisible()
  })

  test('ignores a second press while the first is under way', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, connect: 'hold' }] })
    const posts = recordPosts(page)
    await connectButton(page).click()
    // A press on a disabled button does nothing, even when forced.
    await connectButton(page).click({ force: true })
    await page.evaluate(() => (window as unknown as { __release: () => void }).__release())
    await expect(reviewHeading(page)).toBeVisible()
    // One connection, so one set of requests: testnet refused, mainnet accepted.
    expect(posts.challenge).toHaveLength(2)
  })
})

// Each case drives one failure through the stub's `client_id` scenarios or the mock wallet, and checks the exact words.
test.describe('when something goes wrong', () => {
  test('the person declines the connection', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, connect: 'reject' }] })
    await connectButton(page).click()
    await expect(status(page)).toHaveText('You declined the request in your wallet. Press the button to try again.')
    await expect(connectButton(page)).toBeEnabled()
  })

  test('the person declines to sign, and can try again with the same message', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, sign: 'reject' }] })
    const posts = recordPosts(page)
    await connectButton(page).click()
    await signButton(page).click()
    await expect(status(page)).toHaveText('You declined the request in your wallet. Press the button to try again.')
    await expect(signButton(page)).toBeEnabled()
    await expect(page.locator('pre')).toBeVisible()
    // Nothing was sent to the provider, and a second press asks the wallet again.
    expect(posts.verify).toEqual([])
    await signButton(page).click()
    await expect(status(page)).toHaveText('You declined the request in your wallet. Press the button to try again.')
  })

  test('the wallet fails in some other way', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, connect: 'fail' }] })
    await connectButton(page).click()
    await expect(status(page)).toHaveText('Your wallet could not finish the request. Unlock it, then press the button to try again.')
  })

  test('the wallet shares no account', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, accounts: [] }] })
    await connectButton(page).click()
    await expect(status(page)).toHaveText('Your wallet did not share a Sui account. Unlock it or add an account, then press the button to try again.')
  })

  test('the account names no Sui network', async ({ page }) => {
    await openLogin(page, { wallets: [{ ...DEFAULT_WALLET, chains: ['solana:mainnet'] }] })
    await connectButton(page).click()
    await expect(status(page)).toHaveText('Your wallet did not say which Sui network its account uses. Update it or use another wallet, then try again.')
  })

  test('the challenge has expired', async ({ page }) => {
    await openLogin(page, { client: 'expired' })
    await connectButton(page).click()
    await signButton(page).click()
    await expect(status(page)).toHaveText('This sign-in request has timed out. Go back to the app and start again.')
    // Nothing to press: pressing again cannot help.
    await expect(page.getByRole('button')).toHaveCount(0)
    await expect(page.getByRole('heading', { level: 2, name: 'This sign-in cannot continue' })).toBeFocused()
  })

  test('the provider refuses the request', async ({ page }) => {
    await openLogin(page, { client: 'nobody' })
    await connectButton(page).click()
    await expect(status(page)).toHaveText('The sign-in service did not accept this request. Go back to the app and start again.')
  })

  test('the provider accepts none of the wallet’s networks', async ({ page }) => {
    await openLogin(page, { client: 'nochain' })
    await connectButton(page).click()
    await expect(status(page)).toHaveText('This sign-in service does not accept the network your wallet is using. Switch network in your wallet or use another wallet, then try again.')
    await expect(connectButton(page)).toBeEnabled()
  })

  test('the wallet is a kind the provider cannot check', async ({ page }) => {
    await openLogin(page, { client: 'scheme' })
    await connectButton(page).click()
    await signButton(page).click()
    await expect(status(page)).toHaveText('This kind of wallet is not supported yet. That includes multi-signature wallets, passkey wallets and zkLogin wallets. Use another wallet.')
    await expect(connectButton(page)).toBeEnabled()
  })

  test('the signature is refused', async ({ page }) => {
    await openLogin(page, { client: 'badsig' })
    await connectButton(page).click()
    await signButton(page).click()
    await expect(status(page)).toHaveText('The sign-in service could not check your signature. Press the button to start again.')
  })

  test('the provider is busy or broken', async ({ page }) => {
    await openLogin(page, { client: 'busy' })
    await connectButton(page).click()
    await expect(status(page)).toHaveText('There have been too many sign-in attempts just now. Wait a minute, then press the button to try again.')
    const broken = await page.context().newPage()
    await openLogin(broken, { client: 'broken' })
    await connectButton(broken).click()
    await expect(status(broken)).toHaveText('The sign-in service had a problem. Wait a moment, then press the button to try again.')
  })

  test('the provider sends an answer the page cannot read', async ({ page }) => {
    await openLogin(page, { client: 'garbled' })
    await connectButton(page).click()
    await expect(status(page)).toHaveText('The sign-in service had a problem. Wait a moment, then press the button to try again.')
  })

  test('the network fails', async ({ page }) => {
    await openLogin(page)
    await page.route('**/challenge', (route) => route.abort())
    await connectButton(page).click()
    await expect(status(page)).toHaveText('The page could not reach the sign-in service. Check your connection, then press the button to try again.')
  })

  test('a redirect to another site is refused', async ({ page }) => {
    const seen = await openLogin(page, { client: 'evil' })
    await connectButton(page).click()
    await signButton(page).click()
    await expect(status(page)).toHaveText('The sign-in service sent an address this page does not trust, so it stopped. Go back to the app and start again.')
    expect(seen.navigations, 'the browser must not have gone anywhere').toEqual([])
    expect(new URL(page.url()).pathname).toBe('/authorize')
  })

  test('a redirect with a script address is refused', async ({ page }) => {
    const seen = await openLogin(page, { client: 'unsafe-scheme' })
    await connectButton(page).click()
    await signButton(page).click()
    await expect(status(page)).toHaveText('The sign-in service sent an address this page does not trust, so it stopped. Go back to the app and start again.')
    expect(seen.navigations).toEqual([])
    await expectNoProblems(page, seen)
  })

  test('the page was opened without a request', async ({ page }) => {
    await openLogin(page, { path: '/ui/' })
    await expect(status(page)).toHaveText('This page was opened without a sign-in request. Go back to the app and start again.')
    await expect(page.getByRole('button')).toHaveCount(0)
  })

  test('a request with a value missing is not started', async ({ page }) => {
    await openLogin(page, { query: { state: null } })
    await expect(status(page)).toHaveText('This page was opened without a sign-in request. Go back to the app and start again.')
  })
})

// The way out of a step that is not the one the person wanted.
test.describe('choosing another wallet', () => {
  test('goes back to the list from the review', async ({ page }) => {
    await openLogin(page)
    await connectButton(page).click()
    await page.getByRole('button', { name: 'Choose another wallet' }).click()
    await expect(page.getByRole('heading', { level: 2, name: 'Choose your wallet' })).toBeFocused()
    await expect(connectButton(page)).toBeVisible()
  })
})

// A page that moves under the pointer is hard to use; this one has a reserved stage so a wallet appearing does not push things.
test.describe('the first paint', () => {
  test('does not shift when a wallet is already there', async ({ page, browserName }) => {
    test.skip(browserName !== 'chromium', 'only Chromium reports layout shifts')
    await page.addInitScript(() => {
      const w = window as unknown as { __shift: number }
      w.__shift = 0
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const shift = entry as unknown as { value: number; hadRecentInput: boolean }
          if (!shift.hadRecentInput) w.__shift += shift.value
        }
      }).observe({ type: 'layout-shift', buffered: true })
    })
    await openLogin(page)
    await expect(connectButton(page)).toBeVisible()
    // Let the settle timer run too, so a late change would be counted.
    await page.waitForTimeout(900)
    expect(await page.evaluate(() => (window as unknown as { __shift: number }).__shift)).toBeLessThan(0.02)
  })
})

test.describe('the whole sign-in on one origin', () => {
  test('leaves nothing stored and asks nobody else for anything', async ({ page, baseURL }) => {
    const hosts = new Set<string>()
    page.on('request', (request) => hosts.add(new URL(request.url()).host))
    // This server's own /callback is registered as the app, so the sign-in ends on the origin whose storage can then be read.
    const seen = await openLogin(page, { query: { redirect_uri: new URL('/callback', baseURL).href } })
    await connectButton(page).click()
    await signButton(page).click()
    await expect(page.getByRole('heading', { level: 1, name: 'Back in the app' })).toBeVisible()
    const stored = await page.evaluate(async () => ({
      local: Object.keys(localStorage),
      session: Object.keys(sessionStorage),
      cookie: document.cookie,
      databases: typeof indexedDB.databases === 'function' ? (await indexedDB.databases()).length : 0,
      caches: await caches.keys(),
    }))
    expect(stored).toEqual({ local: [], session: [], cookie: '', databases: 0, caches: [] })
    expect(await page.context().cookies()).toEqual([])
    expect([...hosts]).toEqual([new URL(baseURL ?? '').host])
    expect(seen.navigations).toEqual([])
  })
})
