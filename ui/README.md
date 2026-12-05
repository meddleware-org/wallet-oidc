# wallet-oidc login page (`ui/`)

The one page a person sees when an application sends them to sign in with a wallet: it finds the wallets in the browser, asks one to connect, shows the exact message the person is about to
sign, asks the wallet to sign it, and sends the browser back to the application. The provider ([`../README.md`](../README.md)) serves it: `GET /authorize` returns `dist/index.html` and
everything else is served from `/ui/`. The design is in [`../docs/DESIGN.md`](../docs/DESIGN.md) ("Privacy and safety", "Accessibility and copy").

It is a small vanilla TypeScript page on Vite: no framework, no cookies, no `localStorage`, no `sessionStorage`, no IndexedDB, no web fonts, no analytics and no request to any host but the provider's own.
The authorization request stays in the page's address, as the provider requires. It talks to wallets through the Wallet Standard directly (`@wallet-standard/app`; the Sui types come from
`@mysten/wallet-standard` and are erased at build time) and does **not** use the platform's Vue wallet adapter.

## How it works

1. **Read the request** from `location.search`: `client_id`, `redirect_uri`, `state`, `code_challenge` and `scope` are required; `nonce`, `code_challenge_method` and `response_type` are passed on when present.
   A missing, empty or repeated value (or a `redirect_uri` that is not an absolute web address) stops the page with "This page was opened without a sign-in request. Go back to the app and start again."
2. **List the wallets** that offer both `standard:connect` and `sui:signPersonalMessage`. Wallets that register later appear in the list (the `register` event). With none, after a short wait, the page says
   "No Sui wallet found. Install or unlock one, then reload this page."
3. **First press: connect.** The person presses a wallet's button. The wallet shows its own prompt. If it shares several accounts the page shows a native `<select>`; with one it carries on.
4. **Ask the provider for the message.** For each `sui:` chain of the account, in the wallet's own order, the page posts to `/challenge`; a chain the provider does not accept (`unsupported_chain`) makes it try the next.
5. **Show the message.** The exact text from the provider is in a native `<details>` ("What am I signing?"), open by default, above a **Sign in** button. The wallet has not been asked to sign anything yet.
6. **Second press: sign.** The page asks the wallet to sign the message's exact UTF-8 bytes (`sui:signPersonalMessage`), posts `{challenge_id, signature}` to `/verify`, and, only if the answer's `redirect` is an
   absolute `http(s)` address on the **same origin** as the request's `redirect_uri`, calls `location.assign(redirect)`. Anything else stops the page: "The sign-in service sent an address this page does not trust, so it stopped."

### Why two presses

Connecting and signing are separate on purpose. A wallet's own signing prompt shows the message as the wallet formats it, and some show it badly or not at all. By putting the text on the page first,
and asking the wallet to sign only after a deliberate second press, the person can read what they are agreeing to before any signature exists. The details element is open by default so the text is
visible, not hidden behind a click. The cost is one extra press; the benefit is that a signature is never requested for text the person has not been shown.

### What is posted

`POST /challenge` (JSON, same origin, `credentials: 'omit'`): `client_id`, `redirect_uri`, `state`, `nonce` (only if the request had one), `code_challenge`, `code_challenge_method` and `response_type` (only if the
request had them), `scope`, `chain` and `address`. The provider denies any other member, so the page adds none. `POST /verify`: `challenge_id` and `signature`, nothing else. The page never logs or shows the
signature; it shows the address shortened (first six and last four characters) and never puts the full address anywhere but in the message, which is the text being signed.

### Failures, in words

Every failure becomes a sentence of what happened and what to do next (`src/copy.ts`). Those the person can fix here (a declined prompt, a locked wallet, a busy service, a lost connection, a wallet kind that
is not supported yet) put the wallet list or the Sign in button back; those that end the attempt (a timed-out or already used request, a refused request, an unsafe redirect, no request at all) say to go back to
the app and start again. A signature that the provider has seen is spent, so the page starts again from the wallet list rather than reusing it.

## Files

| Path | What it is |
| --- | --- |
| `index.html` | The static page: `lang`, title, one `h1`, `<main>`, the no-script message, the stage, the status region and the footer (the trading disclosure and contact address). The words are filled in from `src/copy.ts` and `src/footer.ts` at build time. |
| `src/main.ts` | Entry point: reads the request, starts the session, draws the state. |
| `src/flow.ts` | The pure state machine (steps, events, `reduce`) and the mapping of failures to problems. |
| `src/session.ts` | The work behind the buttons (wallet, provider, redirect), with every outside dependency injected as `Env`. |
| `src/params.ts` | Reads the request, builds the `/challenge` body, and `safeRedirect`. |
| `src/encoding.ts` | The message's bytes and the shortened address. |
| `src/wallets.ts` | The Wallet Standard side: which wallets are listed, connect, sign. |
| `src/api.ts`, `src/browser.ts` | The two `fetch` calls; the real `Env`. |
| `src/view.ts`, `src/style.css` | The DOM (native elements, `textContent` only) and the styles (design tokens, light and dark by `prefers-color-scheme`). |
| `src/copy.ts` | **Every user-visible string**, in one place, for review against the copy standard (except the footer's). |
| `src/footer.ts` | The footer's trading disclosure and contact address, from `@meddleware/design-tokens` `notice.json`. Only the build reads it, so the script carries no external host. |
| `tests/` | Unit tests (Vitest): parameters, redirect safety, the state machine, the session with each failure, the byte encoding, the copy, the view in jsdom, the wallets, the API calls, the policy copy. |
| `e2e/` | Browser tests (Playwright): `server.ts` (the provider's headers and routes for the page), `fixtures/stub.ts` (the two endpoints), `fixtures/wallet.ts` (a mock Wallet Standard wallet), `fixtures/csp.txt` (the provider's policy). |
| `scripts/check-dist.mjs` | Proves the build fits the policy and the provider's file rules. |

## Commands

```bash
cd ui
npm ci                      # npm 11.20 wrote the lock file
npm run lint                # stylelint, eslint (with the privacy rules), html-validate
npm run type-check
npm test                    # unit tests
npm run build               # tsc, then vite build into dist/ (base /ui/)
npm run check:dist          # one script, one stylesheet, nothing inline, no external host, only files the provider serves
npm run check:csp           # no inline script (the fleet's shared check, with the provider's policy)
npm run check:csp-sync      # the test policy equals crates/wallet-oidc/src/middleware.rs
npx playwright install chromium firefox webkit
E2E_BROWSERS=all npm run test:e2e     # chromium, firefox, webkit and mobile-chrome; without E2E_BROWSERS only chromium
```

Serve it with the provider: `UI_DIR=ui/dist wallet-oidc serve` (see [`../docs/OPERATIONS.md`](../docs/OPERATIONS.md)). `cargo test --workspace` serves `ui/dist` through the real router
(`crates/wallet-oidc/tests/ui_dist.rs`) and skips that test when the page is not built; CI builds the page first and requires it.

## The policy

The provider sends `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` on every response. So the build
has **one external script and one external stylesheet**, no inline script, style or style attribute, no web font and no third-party request. The browser tests serve the built page with the same header, read from
`e2e/fixtures/csp.txt`; a script (`../scripts/check-csp-sync.sh`), a unit test and a Rust test fail if that file and `middleware.rs` ever differ, and every browser test fails on a `securitypolicyviolation`.

## Accessibility

Native elements throughout: a list of wallets with a `<button>` each, a `<select>` only when a wallet shares several accounts, a `<details>` for the message, a `role="status"` region for progress and problems.
`lang="en"`, one `h1`, focus moves to the new step's heading when a step changes, and a visible focus ring is never removed. Light and dark follow `prefers-color-scheme` from the design tokens. Nothing
animates, so there is no motion to reduce. The browser tests run the fleet's sweep: WCAG 2.2 AA and AAA contrast in light and dark, reflow at 320 px, 200 % text, forced colours, keyboard operation.

## Troubleshooting

- *"No Sui wallet found" with a wallet installed*: the wallet must offer `sui:signPersonalMessage`; a wallet that only signs transactions is not listed.
- *"This sign-in service does not accept the network your wallet is using"*: the provider's `CHAINS` does not include any `sui:` network the account lists (a testnet wallet at a mainnet provider).
- *The browser does not return to the app*: the provider's `redirect` was not on the `redirect_uri`'s origin, or not an `http(s)` address; the page refuses it by design.
- *A blank page*: the page needs JavaScript; with it off it shows "This page needs JavaScript to talk to your wallet."

## Ports

The browser tests listen on port **4301**, which `frontend-config`'s `ports.json` does not list yet; a line for `wallet-oidc-ui` should be added there so the port stays unique.
