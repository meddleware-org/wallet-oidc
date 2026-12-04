// The server the browser tests run against: the provider's login-page routes and headers, in a few dozen lines of Node.
//
//   node e2e/server.ts <build folder> <port>
//
// It does what the provider does for the page and nothing else: `GET /authorize` returns the built `index.html`, `GET /ui/...` serves the
// build's files under the provider's name and extension rules, and the two sign-in endpoints answer through `fixtures/stub.ts`. Every
// response carries the provider's Content-Security-Policy (read from `fixtures/csp.txt`, which a script and a Rust test compare with the
// provider's source), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and never a cookie. The tests run in a browser
// under that policy, so a script, style or request it forbids fails them as it would in production.
//
// Playwright starts this through `playwright.config.ts`. Node strips the types from this file itself (Node 22.18 and later), so there is
// no build step and no extra dependency.

import { readFileSync, statSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join, resolve } from 'node:path'
import { answer } from './fixtures/stub.ts'

/** The build folder and the port, from the command line. */
const [, , folder = 'dist', portText = '4310'] = process.argv
/** The folder as an absolute path, so the checks below compare like with like. */
const root = resolve(folder)
/** The provider's policy, one line. */
const csp = readFileSync(new URL('./fixtures/csp.txt', import.meta.url), 'utf8').trim()

/** The content types the provider serves (the extensions in crates/wallet-oidc/src/routes/ui.rs). */
const TYPES: Record<string, string> = {
  html: 'text/html; charset=utf-8',
  js: 'text/javascript; charset=utf-8',
  mjs: 'text/javascript; charset=utf-8',
  css: 'text/css; charset=utf-8',
  svg: 'image/svg+xml',
  png: 'image/png',
  ico: 'image/x-icon',
  json: 'application/json',
  txt: 'text/plain; charset=utf-8',
  woff2: 'font/woff2',
}

/**
 * Whether a path segment is one the provider would serve: not empty, no leading dot, only letters, digits and `-._`.
 * @param segment - one segment of the path
 * @returns `true` when it is safe
 */
function safeSegment(segment: string): boolean {
  return segment !== '' && !segment.startsWith('.') && /^[A-Za-z0-9._-]+$/.test(segment)
}

/**
 * Sends a response with the provider's headers.
 * @param response - the response to write
 * @param status - the HTTP status
 * @param contentType - the content type
 * @param body - the body
 * @param cache - the `Cache-Control` value (the provider uses `no-cache` for files and `no-store` for the rest)
 */
function send(response: ServerResponse, status: number, contentType: string, body: string | Buffer, cache: string): void {
  response.writeHead(status, {
    'content-type': contentType,
    'cache-control': cache,
    'content-security-policy': csp,
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  })
  response.end(body)
}

/**
 * Sends a JSON body.
 * @param response - the response to write
 * @param status - the HTTP status
 * @param body - the value to send
 */
function sendJson(response: ServerResponse, status: number, body: unknown): void {
  send(response, status, 'application/json', JSON.stringify(body), 'no-store')
}

/**
 * Serves one file of the build, or a JSON 404.
 * @param response - the response to write
 * @param path - the path under the build folder, without a leading slash
 */
function sendFile(response: ServerResponse, path: string): void {
  const segments = path.split('/')
  const extension = path.split('.').pop() ?? ''
  const type = TYPES[extension]
  const file = join(root, ...segments)
  if (!segments.every(safeSegment) || type === undefined || !file.startsWith(root)) return sendJson(response, 404, { error: 'not_found' })
  try {
    if (!statSync(file).isFile()) return sendJson(response, 404, { error: 'not_found' })
    send(response, 200, type, readFileSync(file), 'no-cache')
  } catch {
    sendJson(response, 404, { error: 'not_found' })
  }
}

/**
 * Reads a request's whole body as text.
 * @param request - the request
 * @returns the body
 */
async function readBody(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of request) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks).toString('utf8')
}

/**
 * Routes one request.
 * @param request - the request
 * @param response - the response to write
 */
async function route(request: IncomingMessage, response: ServerResponse): Promise<void> {
  const { pathname } = new URL(request.url ?? '/', 'http://localhost')
  const method = request.method ?? 'GET'
  // The page: the provider returns the built index.html for /authorize, whatever the query, and also for /ui/.
  if (method === 'GET' && (pathname === '/authorize' || pathname === '/ui' || pathname === '/ui/')) return sendFile(response, 'index.html')
  if (method === 'GET' && pathname.startsWith('/ui/')) return sendFile(response, pathname.slice('/ui/'.length))
  if (pathname === '/challenge' || pathname === '/verify') {
    if (method !== 'POST') return sendJson(response, 405, { error: 'method_not_allowed' })
    const result = answer(pathname, request.headers['content-type'] ?? '', await readBody(request))
    return sendJson(response, result.status, result.body)
  }
  // Where a sign-in ends when the test registers this server as the app: a page that says so, standing in for the relying party.
  if (method === 'GET' && pathname === '/callback') {
    return send(response, 200, TYPES.html ?? 'text/html', '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>The app</title></head><body><main><h1>Back in the app</h1></main></body></html>', 'no-store')
  }
  // The provider's liveness route, which Playwright polls to see that the server is up.
  if (method === 'GET' && pathname === '/healthz') return sendJson(response, 200, { status: 'ok' })
  return sendJson(response, 404, { error: 'not_found' })
}

createServer((request, response) => {
  route(request, response).catch(() => sendJson(response, 500, { error: 'server_error' }))
}).listen(Number(portText), '127.0.0.1')
