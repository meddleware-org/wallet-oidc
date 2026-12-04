// The two calls to the provider, `POST /challenge` and `POST /verify`, made with `fetch`.
//
// Same origin, JSON in and out, and no credentials: the provider has no session and sets no cookie, so nothing is sent or kept. A
// redirect is an error (the provider answers these calls itself and never redirects), and nothing is cached. The answer's body is read
// only for the provider's short error code; it never holds the address, the signature or the message.

import type { ApiResult } from './session.ts'

/**
 * Posts a JSON body to the provider.
 * @param path - `/challenge` or `/verify`
 * @param body - the JSON body
 * @returns the parsed answer on success; a refusal with its status and short code; or `unreachable` when the request itself failed
 */
export async function postJson(path: '/challenge' | '/verify', body: unknown): Promise<ApiResult> {
  let response: Response
  try {
    response = await fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(body),
      // No cookies and no other credentials, ever.
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      redirect: 'error',
    })
  } catch {
    return { kind: 'unreachable' }
  }
  // An answer that is not JSON (a proxy's error page, say) is read as no body at all.
  let parsed: unknown = null
  try {
    parsed = await response.json()
  } catch {
    parsed = null
  }
  if (response.ok) {
    // A success the page cannot read is a fault of the service, so it is reported as one.
    return typeof parsed === 'object' && parsed !== null ? { kind: 'ok', body: parsed } : { kind: 'refused', status: 502, code: 'unreadable' }
  }
  const code = typeof parsed === 'object' && parsed !== null && typeof (parsed as { error?: unknown }).error === 'string' ? (parsed as { error: string }).error : ''
  return { kind: 'refused', status: response.status, code }
}
