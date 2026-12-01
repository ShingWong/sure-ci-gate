/**
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial
 * Project lextelligent
 *
 * Historical security scan: every blob reachable from any ref, not just the
 * checkout. The ordinary gate reads the index, so a leak fixed in a later
 * commit stays public in history (and in pull-request refs). This catches it
 * before a public release.
 *
 * Usage (needs full history: actions/checkout fetch-depth: 0):
 *   node scripts/history-check.mjs
 *
 * Findings are deduplicated by blob+path. Author/committer identities are
 * checked against SUN_DENYLIST when it is set; the distinct identities are
 * always printed for review.
 */

import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

import { scanText } from './security-check.mjs'

const MAX_BYTES = 1024 * 1024

function git(args, options = {}) {
  return execFileSync('git', args, { maxBuffer: 1 << 30, ...options }).toString()
}

function denyPatterns() {
  const path = process.env.SUN_DENYLIST
  if (!path) return []
  return readFileSync(path, 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
    .map((literal) => ({ literal, re: new RegExp(literal, 'gi') }))
}

const denylist = denyPatterns()

const objects = git(['rev-list', '--objects', '--all'])
  .split('\n')
  .filter(Boolean)
  .map((line) => {
    const [sha, ...rest] = line.split(' ')
    return { sha, path: rest.join(' ') }
  })

const shaList = [...new Set(objects.map((o) => o.sha))]
const types = new Map()
if (shaList.length) {
  const out = git(['cat-file', '--batch-check'], { input: shaList.join('\n') })
  for (const line of out.split('\n')) {
    const [sha, type, size] = line.split(' ')
    if (sha && type) types.set(sha, { type, size: Number(size) })
  }
}

const blobs = objects.filter((o) => o.path && types.get(o.sha)?.type === 'blob')
const seen = new Set()
const findings = []
let scanned = 0
let skipped = 0

for (const { sha, path } of blobs) {
  // The reviewed allow-list necessarily names the literals it allows, and the
  // scanner itself contains the patterns; neither is a leak.
  if (path === '.security-gate.json' || path === 'scripts/security-check.mjs') continue
  const key = `${sha}\0${path}`
  if (seen.has(key)) continue
  seen.add(key)

  const meta = types.get(sha)
  if (meta.size > MAX_BYTES) {
    skipped += 1
    continue
  }
  const text = git(['cat-file', 'blob', sha])
  if (text.includes('\0')) {
    skipped += 1
    continue
  }
  scanned += 1
  for (const finding of scanText(text, path)) {
    findings.push({ ...finding, blob: sha.slice(0, 12) })
  }
}

const identities = [...new Set(
  git(['log', '--all', '--format=%ae%n%ce'])
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean),
)].sort()

const badIdentities = []
if (denylist.length) {
  for (const email of identities) {
    if (denylist.some((term) => term.re.test(email))) badIdentities.push(email)
  }
}

console.log(`History scan: ${scanned} blob/path pair(s), ${skipped} skipped (binary/large).`)
console.log('Identities in history:')
for (const email of identities) console.log(`  ${email}`)

if (badIdentities.length) {
  console.error('\nIdentities matching the private denylist:')
  for (const email of badIdentities) console.error(`  ${email}`)
}

if (findings.length) {
  console.error('\nHISTORY SECURITY CHECK FAILED — leak still reachable in git history:\n')
  const unique = new Map()
  for (const f of findings) {
    const key = `${f.file}:${f.line}:${f.label}`
    if (!unique.has(key)) unique.set(key, f)
  }
  for (const f of unique.values()) {
    console.error(`  ${f.file}:${f.line} — ${f.label} — ${f.hint} (blob ${f.blob})`)
  }
  console.error('\nRewriting HEAD is not enough: rewrite history or purge the repo.\n')
}

if (findings.length || badIdentities.length) process.exit(1)
console.log('History check passed — no reachable blob or identity matches the gate.')
