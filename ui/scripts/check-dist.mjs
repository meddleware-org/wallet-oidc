#!/usr/bin/env node
// Proves the built login page fits the provider's content security policy and its static-file rules, and carries nothing it must not.
//
//   node scripts/check-dist.mjs dist
//
// Checks, on the build folder:
//   - index.html has exactly one external script and one external stylesheet, and no inline script, no inline <style>, no style
//     attribute and no event-handler attribute (the policy is `script-src 'self'; style-src 'self'`);
//   - no file names an external host: every `http://` or `https://` in the page, script or stylesheet is a W3C namespace identifier,
//     which names a format and is never requested;
//   - no script uses browser storage, a cookie, a beacon, XMLHttpRequest or eval;
//   - no test support (the mock wallet or a stub) was bundled;
//   - every file is one the provider will serve: a safe name (letters, digits, `-._`, no leading dot), a listed extension, and no more
//     than the provider's size limit (crates/wallet-oidc/src/routes/ui.rs);
//   - the page asks crawlers not to index it.
// Exit codes: 0 all checks pass; 1 a check failed (each problem is printed); 2 the command line is wrong.

import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

const dir = process.argv[2]
if (!dir) {
  console.error('usage: check-dist.mjs <build folder>')
  process.exit(2)
}

/** The extensions the provider serves (its `content_type` list); anything else would be a 404. */
const SERVED = new Set(['html', 'js', 'mjs', 'css', 'svg', 'png', 'ico', 'json', 'txt', 'woff2'])
/** The provider's size limit for one file, in bytes. */
const MAX_FILE = 2 * 1024 * 1024
/** Text that must not be in the built page: browser storage, cookies, beacons, old-style requests, dynamic code and test support. */
const FORBIDDEN = [
  /\blocalStorage\b/,
  /\bsessionStorage\b/,
  /\bindexedDB\b/,
  /document\.cookie/,
  /\bsendBeacon\b/,
  /\bXMLHttpRequest\b/,
  /\beval\s*\(/,
  /new Function\s*\(/,
  /Test Wallet/,
  /__e2e/i,
  /@playwright/,
  /vitest/,
]

/**
 * Every file under a folder, recursively.
 * @param {string} folder - the folder to walk
 * @returns {string[]} the paths of the files
 */
function files(folder) {
  return readdirSync(folder).flatMap((name) => {
    const path = join(folder, name)
    return statSync(path).isDirectory() ? files(path) : [path]
  })
}

/** What is wrong, one line each. */
const problems = []
const all = files(dir)
if (all.length === 0) problems.push(`${dir} has no files`)

// Each file must be one the provider can serve.
for (const file of all) {
  const parts = relative(dir, file).split('/')
  for (const part of parts) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(part)) problems.push(`${file}: "${part}" is not a name the provider serves`)
  }
  const extension = file.split('.').pop() ?? ''
  if (!SERVED.has(extension)) problems.push(`${file}: the provider does not serve .${extension} files`)
  if (statSync(file).size > MAX_FILE) problems.push(`${file}: larger than the provider's ${MAX_FILE}-byte limit`)
}

// The page itself.
const html = readFileSync(join(dir, 'index.html'), 'utf8')
const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
if (scripts.length !== 1) problems.push(`index.html has ${scripts.length} scripts, expected 1`)
for (const [, attributes = '', body = ''] of scripts) {
  if (!/\bsrc="[^"]+"/.test(attributes)) problems.push('index.html has an inline script')
  if (body.trim() !== '') problems.push('index.html has a script with content in the page')
}
if ((html.match(/<link\b[^>]*rel="stylesheet"/gi) ?? []).length !== 1) problems.push('index.html must link exactly one stylesheet')
if (/<style\b/i.test(html)) problems.push('index.html has an inline <style>')
if (/\sstyle\s*=/i.test(html)) problems.push('index.html has a style attribute')
if (/\son[a-z]+\s*=/i.test(html)) problems.push('index.html has an event-handler attribute')
if (!/<meta[^>]+name="robots"[^>]+noindex/i.test(html)) problems.push('index.html lacks <meta name="robots" content="noindex">')
if (!/<html[^>]+lang="en"/i.test(html)) problems.push('index.html lacks lang="en"')
if ((html.match(/<h1\b/gi) ?? []).length !== 1) problems.push('index.html must have exactly one h1')
// Everything the page loads is under /ui/ (the provider's route for the build's files).
for (const [, url = ''] of html.matchAll(/(?:src|href)="([^"]+)"/g)) {
  if (!url.startsWith('/ui/') && !url.startsWith('data:')) problems.push(`index.html loads ${url}, which is not under /ui/ or a data address`)
}

// One script and one stylesheet in the build, and no others.
const built = all.filter((f) => /\.(js|mjs|css)$/.test(f))
if (built.filter((f) => /\.m?js$/.test(f)).length !== 1) problems.push('the build must hold exactly one script')
if (built.filter((f) => f.endsWith('.css')).length !== 1) problems.push('the build must hold exactly one stylesheet')

// Text checks over the page, the script and the stylesheet.
for (const file of all.filter((f) => /\.(html|js|mjs|css)$/.test(f))) {
  const text = readFileSync(file, 'utf8')
  // A namespace identifier names a format (the SVG noise overlay in the tokens is one); it is never requested.
  const hosts = [...text.matchAll(/https?:\/\/[^\s"'`)\\]+/g)].map((m) => m[0]).filter((u) => !/^https?:\/\/www\.w3\.org\//.test(u))
  for (const host of new Set(hosts)) problems.push(`${file}: names an external address, ${host}`)
  if (/@import\b/.test(text)) problems.push(`${file}: uses @import, which would be a second request`)
  for (const pattern of FORBIDDEN) if (pattern.test(text)) problems.push(`${file}: matches ${pattern}`)
}

if (problems.length > 0) {
  console.error(problems.join('\n'))
  process.exit(1)
}
console.log(`${dir}: ${all.length} files; one script, one stylesheet, nothing inline, no external host, nothing stored`)
