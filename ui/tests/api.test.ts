// Unit tests for the two calls to the provider: what is sent, and how each kind of answer is read.

import { afterEach, describe, expect, it, vi } from 'vitest'
import { postJson } from '../src/api.ts'

afterEach(() => {
  vi.unstubAllGlobals()
})

/**
 * Replaces `fetch` for one test.
 * @param respond - what `fetch` does
 * @returns the mock, to read its calls
 */
function stub(respond: () => Promise<Response>) {
  // The parameters are declared so the recorded calls are typed; the answer does not depend on them.
  const mock = vi.fn((_path: string, _init?: RequestInit) => respond())
  vi.stubGlobal('fetch', mock)
  return mock
}

describe('postJson', () => {
  it('posts JSON to the same origin, with no credentials, no cache and no referrer', async () => {
    const mock = stub(async () => Response.json({ message: 'm' }))
    await postJson('/challenge', { a: 1 })
    const [path, init] = mock.mock.calls[0] ?? []
    expect(path).toBe('/challenge')
    expect(init).toMatchObject({ method: 'POST', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', redirect: 'error', body: '{"a":1}' })
    expect((init?.headers as Record<string, string>)['content-type']).toBe('application/json')
  })

  it('returns the body of a success', async () => {
    stub(async () => Response.json({ redirect: 'https://app.example.org/cb' }))
    expect(await postJson('/verify', {})).toEqual({ kind: 'ok', body: { redirect: 'https://app.example.org/cb' } })
  })

  it('returns the status and the short code of a refusal, and nothing else of the body', async () => {
    stub(async () => Response.json({ error: 'expired_challenge', detail: 'ignored' }, { status: 400 }))
    expect(await postJson('/verify', {})).toEqual({ kind: 'refused', status: 400, code: 'expired_challenge' })
  })

  it('returns an empty code when the refusal has no readable body', async () => {
    stub(async () => new Response('<html>Bad gateway</html>', { status: 502 }))
    expect(await postJson('/challenge', {})).toEqual({ kind: 'refused', status: 502, code: '' })
    stub(async () => Response.json({ error: 7 }, { status: 400 }))
    expect(await postJson('/challenge', {})).toEqual({ kind: 'refused', status: 400, code: '' })
  })

  it('reads a success that is not a JSON object as a fault of the service', async () => {
    stub(async () => new Response('ok', { status: 200 }))
    expect(await postJson('/challenge', {})).toEqual({ kind: 'refused', status: 502, code: 'unreadable' })
    stub(async () => Response.json(['not', 'an', 'object']))
    expect(await postJson('/challenge', {})).toMatchObject({ kind: 'ok' })
  })

  it('says "unreachable" when the request itself fails', async () => {
    stub(async () => {
      throw new TypeError('Failed to fetch')
    })
    expect(await postJson('/challenge', {})).toEqual({ kind: 'unreachable' })
  })
})
