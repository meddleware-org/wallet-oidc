// A stand-in for the provider's two sign-in endpoints, deterministic and strict, for the browser tests. It answers `POST /challenge` and
// `POST /verify` with the shapes crates/wallet-oidc/src/routes/signin.rs produces: the same members, the same error codes, the same
// refusal of an unknown or missing member, the same single-use challenge.
//
// The scenario is chosen by the request's `client_id`, so a test only has to open the page with the right address (the page passes the
// value through unchanged, as the provider needs). This file has no server in it: `server.ts` calls `answer` for every request.

/** The chain this stub's provider accepts; the mock wallet offers testnet first, so the page's second try is the one that works. */
export const ACCEPTED_CHAIN = 'sui:mainnet'
/** The issuer, as it appears in the answer's `iss`. */
export const ISSUER = 'https://login.example.org'
/** The one redirect address the stub's clients have registered (the provider compares exactly). */
export const REGISTERED_REDIRECT = 'https://app.example.org/callback'
/** A second kind of registered redirect: this server's own `/callback`, so a test can finish a sign-in without leaving the origin. */
export const LOCAL_REDIRECT = /^http:\/\/127\.0\.0\.1:\d+\/callback$/
/** The address a hostile answer sends the browser to. */
export const EVIL_REDIRECT = 'https://evil.example.net/steal'
/** What the mock wallet puts before the base64 of the message bytes to make its "signature". The stub recomputes it. */
export const SIGNATURE_PREFIX = 'mock-signature:'

/** The members the provider accepts in `POST /challenge` (`deny_unknown_fields`). */
const CHALLENGE_MEMBERS = new Set([
  'client_id', 'redirect_uri', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'response_type', 'scope', 'chain', 'address',
])
/** The members that must be present. */
const CHALLENGE_REQUIRED = ['client_id', 'redirect_uri', 'state', 'code_challenge', 'scope', 'chain', 'address']

/** What the stub answers. */
export interface Answer {
  /** The HTTP status. */
  status: number
  /** The JSON body. */
  body: Record<string, unknown>
}

/** A challenge the stub has issued and not yet consumed. */
interface Issued {
  /** The scenario (the request's `client_id`). */
  client: string
  /** The text that was returned to sign. */
  message: string
  /** The request's `redirect_uri`. */
  redirectUri: string
  /** The request's `state`. */
  state: string
}

/** The challenges issued and not yet consumed, by id. A challenge is consumed by the first `/verify` that names it, whatever its result. */
const issued = new Map<string, Issued>()
/** The counter that makes ids and codes different and predictable. */
let counter = 0

/**
 * A refusal in the provider's shape.
 * @param status - the HTTP status
 * @param error - the short error code
 * @returns the answer
 */
function refuse(status: number, error: string): Answer {
  return { status, body: { error } }
}

/**
 * The text a challenge asks the wallet to sign, in the provider's layout (wallet-siwx, version 1), with fixed times.
 * @param chain - the chain
 * @param address - the address
 * @param id - the challenge id
 * @returns the message
 */
export function messageFor(chain: string, address: string, id: string): string {
  return [
    `login.example.org wants you to sign in with your Sui account:\n${address}\n`,
    'Sign in to the example app. This shares a stable pseudonymous identifier.\n',
    `URI: ${ISSUER}\nVersion: 1\nChain ID: ${chain}\nNonce: ${id}\nIssued At: 2026-12-04T10:00:00Z\nExpiration Time: 2026-12-04T10:05:00Z\nRequest ID: 0123456789abcdef`,
  ].join('\n')
}

/**
 * The signature the mock wallet gives for a message: a prefix and the base64 of the message's UTF-8 bytes. The stub compares it with the
 * stored message, so a page that signed different bytes (trimmed, re-encoded) is refused as the provider would refuse it.
 * @param message - the text that was signed
 * @returns the signature the mock wallet produces
 */
export function expectedSignature(message: string): string {
  return SIGNATURE_PREFIX + Buffer.from(message, 'utf8').toString('base64')
}

/**
 * Answers `POST /challenge`.
 * @param body - the parsed JSON body
 * @returns the answer
 */
function challenge(body: unknown): Answer {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return refuse(400, 'malformed_body')
  const members = body as Record<string, unknown>
  // An extra member, a missing one or a value that is not text is a refusal, as with the provider's strict parsing.
  for (const key of Object.keys(members)) if (!CHALLENGE_MEMBERS.has(key)) return refuse(400, 'malformed_body')
  for (const key of CHALLENGE_REQUIRED) if (typeof members[key] !== 'string' || members[key] === '') return refuse(400, 'malformed_body')
  const text = (key: string): string => String(members[key])
  // `response_type` and `code_challenge_method`, when repeated, must be what the provider implies.
  if (members.response_type !== undefined && members.response_type !== 'code') return refuse(400, 'unsupported_response_type')
  if (members.code_challenge_method !== undefined && members.code_challenge_method !== 'S256') return refuse(400, 'invalid_request')
  const client = text('client_id')
  if (!SCENARIOS.has(client)) return refuse(400, 'invalid_client')
  if (text('redirect_uri') !== REGISTERED_REDIRECT && !LOCAL_REDIRECT.test(text('redirect_uri'))) return refuse(400, 'invalid_redirect_uri')
  if (client === 'busy') return refuse(429, 'too_many_challenges')
  if (client === 'broken') return refuse(500, 'server_error')
  if (client === 'garbled') return { status: 200, body: { unexpected: true } }
  const chain = text('chain')
  if (client === 'nochain' || chain !== ACCEPTED_CHAIN) return refuse(400, 'unsupported_chain')
  counter += 1
  const id = counter.toString(16).padStart(32, '0')
  const message = messageFor(chain, text('address'), id)
  issued.set(id, { client, message, redirectUri: text('redirect_uri'), state: text('state') })
  return { status: 200, body: { message, challenge_id: id, expires_at: '2026-12-04T10:05:00Z' } }
}

/**
 * Answers `POST /verify`. The challenge is spent first, as the provider does it.
 * @param body - the parsed JSON body
 * @returns the answer
 */
function verify(body: unknown): Answer {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return refuse(400, 'malformed_body')
  const members = body as Record<string, unknown>
  if (Object.keys(members).sort().join() !== 'challenge_id,signature') return refuse(400, 'malformed_body')
  const { challenge_id: id, signature } = members
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id) || typeof signature !== 'string' || signature === '' || signature.length > 1024) {
    return refuse(400, 'invalid_request')
  }
  const record = issued.get(id)
  issued.delete(id)
  if (record === undefined) return refuse(400, 'invalid_challenge')
  if (record.client === 'used') return refuse(400, 'invalid_challenge')
  if (record.client === 'expired') return refuse(400, 'expired_challenge')
  if (record.client === 'scheme') return refuse(400, 'unsupported_scheme')
  if (record.client === 'badsig' || signature !== expectedSignature(record.message)) return refuse(400, 'invalid_signature')
  if (record.client === 'evil') return { status: 200, body: { redirect: `${EVIL_REDIRECT}?code=stolen&state=${encodeURIComponent(record.state)}` } }
  if (record.client === 'unsafe-scheme') return { status: 200, body: { redirect: 'javascript:alert(1)' } }
  const query = new URLSearchParams({ code: `code-${counter}`, state: record.state, iss: ISSUER })
  return { status: 200, body: { redirect: `${record.redirectUri}?${query.toString()}` } }
}

/** The scenarios, by `client_id`. */
export const SCENARIOS = new Set([
  'app', 'busy', 'broken', 'garbled', 'nochain', 'used', 'expired', 'scheme', 'badsig', 'evil', 'unsafe-scheme',
])

/**
 * Answers a request to one of the two endpoints.
 * @param path - `/challenge` or `/verify`
 * @param contentType - the request's content type
 * @param text - the request's body
 * @returns the answer
 */
export function answer(path: string, contentType: string, text: string): Answer {
  // The provider reads only `application/json` bodies.
  if (contentType.split(';')[0]?.trim().toLowerCase() !== 'application/json') return refuse(400, 'not_json')
  let body: unknown
  try {
    body = JSON.parse(text)
  } catch {
    return refuse(400, 'malformed_body')
  }
  return path === '/challenge' ? challenge(body) : verify(body)
}
