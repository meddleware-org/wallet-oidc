// The policy the browser tests apply must be the one the provider sends. The same comparison runs as scripts/check-csp-sync.sh and as a
// Rust test; this one runs with the unit tests, so a change to either side fails `npm test` as well.

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

describe('the test policy', () => {
  it('equals CONTENT_SECURITY_POLICY in the provider’s middleware', () => {
    const source = readFileSync(new URL('../../crates/wallet-oidc/src/middleware.rs', import.meta.url), 'utf8')
    const provider = /CONTENT_SECURITY_POLICY: &str = "([^"]*)"/.exec(source)?.[1]
    const fixture = readFileSync(new URL('../e2e/fixtures/csp.txt', import.meta.url), 'utf8').trim()
    expect(provider, 'the constant was not found in middleware.rs').toBeTruthy()
    expect(fixture).toBe(provider)
  })

  it('allows only the page’s own origin for scripts, styles and requests', () => {
    const fixture = readFileSync(new URL('../e2e/fixtures/csp.txt', import.meta.url), 'utf8').trim()
    const directives = new Map(fixture.split(';').map((d) => d.trim().split(/\s+/) as [string, ...string[]]).map(([name, ...values]) => [name, values]))
    expect(directives.get('default-src')).toEqual(["'none'"])
    expect(directives.get('script-src')).toEqual(["'self'"])
    expect(directives.get('style-src')).toEqual(["'self'"])
    expect(directives.get('connect-src')).toEqual(["'self'"])
    expect(fixture).not.toMatch(/unsafe-inline|unsafe-eval|https?:/)
  })
})
