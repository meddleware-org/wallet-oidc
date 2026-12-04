// Unit tests for the request the page reads, the body it posts and the one check on where the browser may go at the end.

import { describe, expect, it } from 'vitest'
import { challengeBody, originOf, readParams, safeRedirect } from '../src/params.ts'

/** A complete, valid query string. */
const QUERY =
  'client_id=app&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&response_type=code&scope=openid%20wallets&state=s-1&nonce=n-1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256'

describe('readParams', () => {
  // The page repeats these values to the provider, so any change on the way (decoding twice, trimming) would make the provider refuse them.
  it('reads every value exactly as it came, decoded once', () => {
    expect(readParams(`?${QUERY}`)).toEqual({
      clientId: 'app',
      redirectUri: 'https://app.example.org/callback',
      state: 's-1',
      nonce: 'n-1',
      codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      codeChallengeMethod: 'S256',
      responseType: 'code',
      scope: 'openid wallets',
    })
  })

  // `location.search` has the question mark, but a caller may hold only the query part.
  it('accepts a query without the leading question mark', () => {
    expect(readParams(QUERY)?.clientId).toBe('app')
  })

  // The provider reads a missing method as S256 and a missing response type as code, so the page must not invent either.
  it('leaves the optional values null when the request has none', () => {
    const query = new URLSearchParams(QUERY)
    for (const name of ['nonce', 'code_challenge_method', 'response_type']) query.delete(name)
    expect(readParams(query.toString())).toMatchObject({ nonce: null, codeChallengeMethod: null, responseType: null })
  })

  // The five values /challenge requires: without any one of them the provider would refuse the call, so the page stops first.
  it.each(['client_id', 'redirect_uri', 'state', 'code_challenge', 'scope'])('refuses a request with no %s', (name) => {
    const query = new URLSearchParams(QUERY)
    query.delete(name)
    expect(readParams(query.toString())).toBeNull()
  })

  it.each(['client_id', 'state', 'scope'])('refuses a request where %s is empty', (name) => {
    const query = new URLSearchParams(QUERY)
    query.set(name, '')
    expect(readParams(query.toString())).toBeNull()
  })

  // A repeated parameter is ambiguous; the provider refuses it at /authorize, so a page that still has one was reached another way.
  it.each(['client_id', 'state', 'nonce', 'response_type'])('refuses a request that repeats %s, as the provider does', (name) => {
    expect(readParams(`${QUERY}&${name}=again`)).toBeNull()
  })

  // The end of the flow compares origins, which only an absolute web address has.
  it('refuses a redirect address that is not an absolute web address', () => {
    for (const bad of ['/callback', 'callback', 'javascript:alert(1)', 'data:text/html,hi', 'not a url']) {
      const query = new URLSearchParams(QUERY)
      query.set('redirect_uri', bad)
      expect(readParams(query.toString()), bad).toBeNull()
    }
  })

  it('refuses an empty query', () => {
    expect(readParams('')).toBeNull()
    expect(readParams('?')).toBeNull()
  })
})

describe('challengeBody', () => {
  const params = readParams(QUERY)
  if (params === null) throw new Error('the fixture query must be valid')

  // The provider parses /challenge with `deny_unknown_fields`: the body is exactly the request again plus two members.
  it('is the request again, plus the chain and the address, and nothing else', () => {
    expect(challengeBody(params, 'sui:testnet', '0xabc')).toEqual({
      client_id: 'app',
      redirect_uri: 'https://app.example.org/callback',
      state: 's-1',
      nonce: 'n-1',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256',
      response_type: 'code',
      scope: 'openid wallets',
      chain: 'sui:testnet',
      address: '0xabc',
    })
  })

  // `Option` members are read as absent when missing; a null or an empty string would be a different request.
  it('leaves out the members the request did not have, because the provider reads an extra one as an error', () => {
    const bare = { ...params, nonce: null, codeChallengeMethod: null, responseType: null }
    expect(Object.keys(challengeBody(bare, 'sui:mainnet', '0xabc')).sort()).toEqual(
      ['address', 'chain', 'client_id', 'code_challenge', 'redirect_uri', 'scope', 'state'],
    )
  })

  it('never invents a member (the provider denies unknown ones)', () => {
    const allowed = new Set(['client_id', 'redirect_uri', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'response_type', 'scope', 'chain', 'address'])
    for (const key of Object.keys(challengeBody(params, 'sui:mainnet', '0x1'))) expect(allowed.has(key), key).toBe(true)
  })
})

describe('originOf', () => {
  it('names the origin of a web address', () => {
    expect(originOf('https://app.example.org/callback?x=1')).toBe('https://app.example.org')
    expect(originOf('http://127.0.0.1:8080/cb')).toBe('http://127.0.0.1:8080')
  })

  // `new URL` accepts all of these; only the two web schemes may be navigated to.
  it('has no origin for anything that is not an absolute web address', () => {
    for (const bad of ['', '/relative', 'javascript:alert(1)', 'data:text/html,x', 'blob:https://a.example/x', 'ftp://a.example/', 'mailto:a@b.example']) {
      expect(originOf(bad), bad).toBeNull()
    }
  })
})

describe('safeRedirect', () => {
  const uri = 'https://app.example.org/callback'

  it('allows the address the provider builds: the redirect URI with the code, state and issuer', () => {
    const redirect = `${uri}?code=abc&state=s-1&iss=https%3A%2F%2Flogin.example.org`
    expect(safeRedirect(redirect, uri)).toBe(redirect)
  })

  it('allows another path on the same origin', () => {
    expect(safeRedirect('https://app.example.org/other?code=1', uri)).toBe('https://app.example.org/other?code=1')
  })

  // Each row is a way an altered answer could point the browser somewhere the request did not name.
  it.each([
    ['another host', 'https://evil.example.net/callback?code=1'],
    ['a look-alike host', 'https://app.example.org.evil.example.net/callback'],
    ['user information that hides the host', 'https://app.example.org@evil.example.net/callback'],
    ['another port', 'https://app.example.org:8443/callback'],
    ['another scheme', 'http://app.example.org/callback'],
    ['a relative address', '/callback?code=1'],
    ['a script address', 'javascript:alert(1)'],
    ['a data address', 'data:text/html,<script>alert(1)</script>'],
    ['an empty string', ''],
  ])('refuses %s', (_name, redirect) => {
    expect(safeRedirect(redirect, uri)).toBeNull()
  })

  // The answer is untrusted JSON, so the member may be any type.
  it.each([undefined, null, 42, {}, ['https://app.example.org/callback'], true])('refuses a value that is not text: %o', (redirect) => {
    expect(safeRedirect(redirect, uri)).toBeNull()
  })

  it('refuses everything when the request’s own redirect address is unusable', () => {
    expect(safeRedirect('https://app.example.org/callback', 'not a url')).toBeNull()
    expect(safeRedirect('javascript:alert(1)', 'javascript:alert(1)')).toBeNull()
  })
})
