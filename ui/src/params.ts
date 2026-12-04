// The authorization request as the page reads it, what the page posts back to the provider, and the one check on where the browser
// may be sent at the end.
//
// The provider keeps no session and sets no cookie (docs/DESIGN.md, "Privacy and safety"): the request stays in this page's address, and
// the page repeats it in `POST /challenge`, where the provider validates it again from scratch. So the page passes the values through
// exactly as they came. It trusts none of them for anything but being sent back; it never shows them.

/** The authorization request, as read from the address. Every field is the value in the address, unchanged. */
export interface AuthParams {
  /** `client_id`. */
  readonly clientId: string
  /** `redirect_uri`, an absolute URL (the end of the flow compares the provider's answer with it). */
  readonly redirectUri: string
  /** `state`, opaque. */
  readonly state: string
  /** `nonce`, or `null` when the request had none (it is optional). */
  readonly nonce: string | null
  /** `code_challenge` (PKCE, S256). */
  readonly codeChallenge: string
  /** `code_challenge_method`, or `null` when absent (the provider treats the page's omission as `S256`). */
  readonly codeChallengeMethod: string | null
  /** `response_type`, or `null` when absent (the provider treats the page's omission as `code`). */
  readonly responseType: string | null
  /** `scope`. */
  readonly scope: string
}

/** The body of `POST /challenge`: the request again, plus the chain and the address. The provider refuses any other member. */
export interface ChallengeBody {
  /** `client_id`. */
  client_id: string
  /** `redirect_uri`. */
  redirect_uri: string
  /** `state`. */
  state: string
  /** `nonce`, present only when the request had one. */
  nonce?: string
  /** `code_challenge`. */
  code_challenge: string
  /** `code_challenge_method`, present only when the request had one. */
  code_challenge_method?: string
  /** `response_type`, present only when the request had one. */
  response_type?: string
  /** `scope`. */
  scope: string
  /** The CAIP-2 chain id, such as `sui:testnet`. */
  chain: string
  /** The wallet's address, exactly as the wallet gave it. */
  address: string
}

/**
 * Reads the request from the page's query string.
 *
 * The provider only serves this page for a request it has validated, so a missing value means the page was opened some other way (a
 * bookmark, a copied address with the query cut off). A parameter given twice is refused, as the provider refuses it, because nothing
 * may be guessed about an ambiguous request.
 * @param search - `location.search`, with or without the leading `?`
 * @returns the request, or `null` when a required value is missing, repeated or not usable
 */
export function readParams(search: string): AuthParams | null {
  const query = new URLSearchParams(search)
  /** One value, or `undefined` when absent, and a marker for a repeated one. */
  const one = (name: string): string | null | undefined => {
    const all = query.getAll(name)
    if (all.length === 0) return undefined
    return all.length === 1 ? (all[0] ?? undefined) : null
  }
  // A required value must be present, once, and not empty.
  const required = (name: string): string | null => {
    const value = one(name)
    return value ? value : null
  }
  // An optional value must be absent or given once; an empty one counts as absent.
  const optional = (name: string): string | null | 'repeated' => {
    const value = one(name)
    if (value === null) return 'repeated'
    return value ? value : null
  }
  const clientId = required('client_id')
  const redirectUri = required('redirect_uri')
  const state = required('state')
  const codeChallenge = required('code_challenge')
  const scope = required('scope')
  const nonce = optional('nonce')
  const method = optional('code_challenge_method')
  const responseType = optional('response_type')
  if (!clientId || !redirectUri || !state || !codeChallenge || !scope) return null
  if (nonce === 'repeated' || method === 'repeated' || responseType === 'repeated') return null
  // The end of the flow needs the redirect URI's origin, so one that does not parse as an absolute URL is no use.
  if (originOf(redirectUri) === null) return null
  return { clientId, redirectUri, state, nonce, codeChallenge, codeChallengeMethod: method, responseType, scope }
}

/**
 * The body of `POST /challenge` for a request, a chain and an address. Optional members are left out when the request had no value,
 * because the provider reads a missing member as its default and an extra one as an error.
 * @param params - the request
 * @param chain - the CAIP-2 chain id to ask for
 * @param address - the wallet's address
 * @returns the JSON body
 */
export function challengeBody(params: AuthParams, chain: string, address: string): ChallengeBody {
  return {
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    state: params.state,
    ...(params.nonce === null ? {} : { nonce: params.nonce }),
    code_challenge: params.codeChallenge,
    ...(params.codeChallengeMethod === null ? {} : { code_challenge_method: params.codeChallengeMethod }),
    ...(params.responseType === null ? {} : { response_type: params.responseType }),
    scope: params.scope,
    chain,
    address,
  }
}

/**
 * The origin of an absolute web address.
 * @param value - text that may be an absolute `http:` or `https:` URL
 * @returns the origin, or `null` when the text is relative, malformed or not a web address (`javascript:`, `data:` and the like)
 */
export function originOf(value: string): string | null {
  try {
    const url = new URL(value)
    // Only web addresses: a `javascript:` or `data:` address has an opaque origin and must never be navigated to.
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
    return url.origin
  } catch {
    return null
  }
}

/**
 * Decides where the browser may go when the provider says the sign-in worked. The address must be an absolute web address on the same
 * origin as the request's `redirect_uri`: the provider builds it from that value, so anything else means the answer was altered.
 * @param redirect - the `redirect` member of the provider's answer (any type: the answer is untrusted until checked)
 * @param redirectUri - the request's `redirect_uri`
 * @returns the address to go to, or `null` to refuse
 */
export function safeRedirect(redirect: unknown, redirectUri: string): string | null {
  if (typeof redirect !== 'string') return null
  const wanted = originOf(redirectUri)
  const got = originOf(redirect)
  if (wanted === null || got === null || wanted !== got) return null
  return new URL(redirect).href
}
