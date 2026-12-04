// Unit tests for the bytes the wallet signs and the shortened address.

import { describe, expect, it } from 'vitest'
import { messageBytes, shortAddress } from '../src/encoding.ts'

/** The provider's message layout, with a line break between each part (the real text is built in wallet-siwx). */
const MESSAGE = 'login.example.org wants you to sign in with your Sui account:\n0xabc\n\nSign in.\n\nURI: https://login.example.org\nVersion: 1'

describe('messageBytes', () => {
  // The provider checks the signature over the bytes of its own text, so these bytes are what decides a sign-in.
  it('is the exact UTF-8 of the text', () => {
    expect(Buffer.from(messageBytes(MESSAGE)).toString('utf8')).toBe(MESSAGE)
    expect([...messageBytes('Sui')]).toEqual([0x53, 0x75, 0x69])
  })

  // The message has line breaks as part of its layout; a changed line ending is a different message.
  it('keeps line feeds as they are and adds none', () => {
    const bytes = messageBytes('a\nb')
    expect([...bytes]).toEqual([0x61, 0x0a, 0x62])
    expect([...messageBytes('a\r\nb')]).toEqual([0x61, 0x0d, 0x0a, 0x62])
  })

  // The page must not tidy the text: even Unicode normalisation changes the bytes.
  it('does not trim, normalise or add a trailing newline', () => {
    expect(Buffer.from(messageBytes('  x \n')).toString('utf8')).toBe('  x \n')
    // Two ways to write é are two different byte strings, and the page must not turn one into the other.
    expect([...messageBytes('é')]).toEqual([0xc3, 0xa9])
    expect([...messageBytes('é')]).toEqual([0x65, 0xcc, 0x81])
  })

  // JavaScript strings are UTF-16, so a character outside the basic plane is a surrogate pair that must become one four-byte sequence.
  it('encodes characters outside the basic plane as four bytes', () => {
    expect([...messageBytes('\u{1F512}')]).toEqual([0xf0, 0x9f, 0x94, 0x92])
  })

  it('encodes the empty text as no bytes', () => {
    expect(messageBytes('')).toHaveLength(0)
  })
})

describe('shortAddress', () => {
  // First six characters (`0x` and four) and last four: enough to recognise an address, not enough to copy it.
  it('keeps the first six characters and the last four', () => {
    expect(shortAddress(`0x${'ab12'.repeat(16)}`)).toBe('0xab12…ab12')
    expect(shortAddress('0x1234567890abcdef')).toBe('0x1234…cdef')
  })

  it('leaves a value too short to shorten as it is', () => {
    expect(shortAddress('0x12')).toBe('0x12')
    expect(shortAddress('')).toBe('')
    expect(shortAddress('123456789012')).toBe('123456789012')
  })

  it('never contains the middle of a long address', () => {
    const full = `0x${'0123456789abcdef'.repeat(4)}`
    const short = shortAddress(full)
    expect(short.length).toBeLessThan(full.length / 3)
    expect(full.includes(short.replace('…', ''))).toBe(false)
  })
})
