// Unit tests for the words of the page: none empty, none long, none with chain jargon, and every placeholder in index.html has its text.

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { copy, problemMessage, problems } from '../src/copy.ts'
import type { ProblemId } from '../src/copy.ts'
import { footer } from '../src/footer.ts'

/** The longest sentence allowed, in words (the copy standard asks for short sentences, one idea each). */
const MAX_WORDS = 24
/** The most sentences in one message (what happened, what to do, and at most one more). */
const MAX_SENTENCES = 3
/** Names a person would not know. Wallet and chain names that the page must say (Sui, zkLogin) are not in the list. */
const JARGON = /SIWX|SIWE|CAIP|EIP-|JWT|OIDC|nonce|\bBCS\b|\bRPC\b|digest|\bgas\b|mnemonic|epoch/i

/**
 * Every string of the page, with the sample text a wallet would supply for the ones that are sentences with a gap.
 * @returns the name of each string and its text
 */
function allStrings(): Array<[string, string]> {
  const out: Array<[string, string]> = []
  for (const [name, value] of Object.entries(copy)) {
    if (typeof value === 'string') out.push([`copy.${name}`, value])
    else out.push([`copy.${name}()`, name === 'accountOption' ? (value as (a: number, b: string) => string)(2, '0xab12…ab12') : (value as (a: string) => string)('Test Wallet')])
  }
  for (const [id, { what, next }] of Object.entries(problems)) out.push([`problems.${id}.what`, what], [`problems.${id}.next`, next])
  return out
}

/**
 * The sentences of a text.
 * @param text - the text
 * @returns its sentences, without the final stop
 */
function sentences(text: string): string[] {
  return text.split(/(?<=[.!?…])\s+/).map((s) => s.trim()).filter(Boolean)
}

describe('the copy', () => {
  it('has no empty string', () => {
    for (const [name, text] of allStrings()) expect(text.trim(), name).not.toBe('')
  })

  it('has short sentences, a few to a message', () => {
    for (const [name, text] of allStrings()) {
      const parts = sentences(text)
      expect(parts.length, `${name} has ${parts.length} sentences`).toBeLessThanOrEqual(MAX_SENTENCES)
      for (const sentence of parts) {
        const words = sentence.split(/\s+/).length
        expect(words, `${name}: "${sentence}" has ${words} words`).toBeLessThanOrEqual(MAX_WORDS)
      }
    }
  })

  it('uses no chain jargon', () => {
    for (const [name, text] of allStrings()) expect(text, name).not.toMatch(JARGON)
  })

  it('says each problem as what happened and what to do next, each ending in a full stop', () => {
    for (const [id, { what, next }] of Object.entries(problems)) {
      expect(what, `${id}.what`).toMatch(/[.]$/)
      expect(next, `${id}.next`).toMatch(/[.]$/)
      expect(problemMessage(id as ProblemId)).toBe(`${what} ${next}`)
    }
  })

  it('keeps the words the brief fixes', () => {
    expect(copy.noscript).toBe('This page needs JavaScript to talk to your wallet.')
    expect(copy.noWallets).toBe('No Sui wallet found. Install or unlock one, then reload this page.')
    expect(copy.detailsSummary).toBe('What am I signing?')
    expect(problemMessage('declined')).toBe('You declined the request in your wallet. Press the button to try again.')
    expect(problemMessage('timed-out')).toBe('This sign-in request has timed out. Go back to the app and start again.')
  })

  it('names the kinds of wallet that are not supported yet', () => {
    const text = problemMessage('unsupported-scheme')
    for (const kind of ['multi-signature', 'passkey', 'zkLogin']) expect(text).toContain(kind)
    expect(text).toContain('Use another wallet.')
  })

  it('writes in British English', () => {
    for (const [name, text] of allStrings()) expect(text, name).not.toMatch(/\b(color|center|authorize|organization)\b/i)
  })

  it('fills the sentences that take a name or an address', () => {
    expect(copy.connectWith('Test Wallet')).toBe('Connect Test Wallet')
    expect(copy.reviewIntro('0xab12…ab12')).toContain('0xab12…ab12')
    expect(copy.accountOption(2, '0xab12…ab12')).toBe('Account 2: 0xab12…ab12')
  })

  it('gives every placeholder in index.html a string', () => {
    const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8')
    const names = [...html.matchAll(/%copy\.(\w+)%/g)].map((match) => match[1])
    expect(names.length).toBeGreaterThan(0)
    for (const name of names) expect(typeof (copy as Record<string, unknown>)[name ?? ''], String(name)).toBe('string')
  })

  // The footer's placeholders take the company's particulars from src/footer.ts (design-tokens notice.json).
  it('gives every footer placeholder a string, and the disclosure names the company and its number', () => {
    const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8')
    const names = [...html.matchAll(/%footer\.(\w+)%/g)].map((match) => match[1])
    expect(names).toEqual(['disclosure', 'contact'])
    for (const name of names) expect(typeof (footer as Record<string, unknown>)[name ?? ''], String(name)).toBe('string')
    expect(footer.disclosure).toContain('Meddleware Ltd')
    expect(footer.disclosure).toContain('17599393')
  })
})
