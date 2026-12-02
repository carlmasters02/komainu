#!/usr/bin/env bun
// Checks signed Komainu releases (docs/release-signing.md) with Bun's built-in crypto and no dependencies.
// A release is signed by signing RELEASE.txt, a short manifest naming its version, its commit and the hash of its
// SHA256SUMS, with minisign (https://jedisct1.github.io/minisign/) and an offline key. fork/update.sh runs:
//   bun fork/verify-minisign.ts release --keys fork/release-signing.pub [--conf fork/release-signing.conf] \
//     --version 2.4.3-komainu.1 [--commit <sha>] --manifest RELEASE.txt --signature RELEASE.txt.minisig
// It prints the signed SHA256SUMS hash, or "unsigned" when an unsigned release is still allowed, and exits 1 on
// anything else: a bad signature, an unknown key, or a manifest that names another version or commit.
import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto"
import { existsSync, readFileSync } from "node:fs"

export type PublicKey = { id: string; key: KeyObject }
export type Manifest = { version: string; commit: string; sha256sums: string }

export const RELEASE_NAME = /^[0-9]+\.[0-9]+\.[0-9]+-komainu(\.[0-9]+)?$/ // the same rule fork/update.sh applies
const ED25519_SPKI = Buffer.from("302a300506032b6570032100", "hex")

const fail = (msg: string): never => {
  throw new Error(msg)
}
const decode = (text: string, length: number, what: string) => {
  const bytes = /^[A-Za-z0-9+/]+={0,2}$/.test(text) ? Buffer.from(text, "base64") : Buffer.alloc(0)
  return bytes.length === length ? bytes : fail(`${what} is not valid minisign data`)
}
// How minisign itself prints a key id (the 8 bytes as a little-endian number), so messages match `minisign -V`.
export const keyName = (id: string) => Buffer.from(id, "hex").reverse().toString("hex").toUpperCase()

// A key file holds one or more minisign public keys, so a new key can be added before the old one is retired.
export function parsePublicKeys(text: string): PublicKey[] {
  const keys: PublicKey[] = []
  for (const raw of text.split("\n")) {
    const line = raw.trim()
    if (!line || line.startsWith("#") || line.startsWith("untrusted comment:")) continue
    const b = decode(line, 42, "public key")
    if (b.subarray(0, 2).toString("latin1") !== "Ed") fail("public key is not an Ed25519 minisign key")
    const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI, b.subarray(10)]), format: "der", type: "spki" })
    keys.push({ id: b.subarray(2, 10).toString("hex"), key })
  }
  return keys.length ? keys : fail("no public key found")
}

// Checks a minisign signature file over `message`, including the signed trusted comment. Throws if anything is off.
export function verifySignature(keys: PublicKey[], message: Buffer, signature: string) {
  const lines = signature.replace(/\n$/, "").split("\n")
  if (lines.length !== 4 || !lines[0].startsWith("untrusted comment:") || !lines[2].startsWith("trusted comment: "))
    fail("signature file is not in minisign format")
  const sig = decode(lines[1], 74, "signature")
  const global = decode(lines[3], 64, "trusted comment signature")
  const alg = sig.subarray(0, 2).toString("latin1")
  if (alg !== "ED" && alg !== "Ed") fail("signature uses an unknown algorithm")
  const id = sig.subarray(2, 10).toString("hex")
  const key = keys.find((k) => k.id === id) ?? fail(`signed by key ${keyName(id)}, which is not a trusted key`)
  // "ED" signs the BLAKE2b-512 hash of the file (minisign's default since 0.8); "Ed" signs the file itself.
  const signed = alg === "ED" ? createHash("blake2b512").update(message).digest() : message
  if (!verify(null, signed, key.key, sig.subarray(10))) fail("signature does not match")
  const trusted = Buffer.from(lines[2].slice("trusted comment: ".length), "utf8")
  if (!verify(null, Buffer.concat([sig.subarray(10), trusted]), key.key, global)) fail("trusted comment was altered")
  return { keyId: keyName(id), trustedComment: trusted.toString("utf8") }
}

// RELEASE.txt: a fixed first line, then exactly these three fields, each once, nothing else.
export function parseManifest(text: string): Manifest {
  if (!text.endsWith("\n")) fail("manifest must end with a newline")
  const [first, ...rest] = text.slice(0, -1).split("\n")
  if (first !== "komainu-release v1") fail("manifest is not a komainu-release v1 manifest")
  const rules: Record<keyof Manifest, RegExp> = {
    version: RELEASE_NAME,
    commit: /^[0-9a-f]{40}$/,
    sha256sums: /^[0-9a-f]{64}$/,
  }
  const out: Partial<Manifest> = {}
  for (const line of rest) {
    const m = /^([a-z0-9]+) (\S+)$/.exec(line) ?? fail(`manifest line ${JSON.stringify(line)} is malformed`)
    const field = m[1] as keyof Manifest
    if (!(field in rules)) fail(`manifest has an unknown field ${m[1]}`)
    if (field in out) fail(`manifest repeats ${field}`)
    if (!rules[field].test(m[2])) fail(`manifest ${field} is malformed`)
    out[field] = m[2]
  }
  for (const field of Object.keys(rules)) if (!(field in out)) fail(`manifest has no ${field}`)
  return out as Manifest
}

export function compareVersions(a: string, b: string) {
  const parts = (v: string) => {
    const m = /^([0-9]+)\.([0-9]+)\.([0-9]+)-komainu(?:\.([0-9]+))?$/.exec(v) ?? fail(`${v} is not a release name`)
    return [m[1], m[2], m[3], m[4] ?? "0"].map(Number)
  }
  const [x, y] = [parts(a), parts(b)]
  for (let i = 0; i < 4; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1
  return 0
}

// fork/release-signing.conf: `required_from=<release>` makes signatures mandatory from that release on.
// Without it, a missing signature only warns (a bad one always fails). Unknown settings fail closed.
export function parsePolicy(text: string | undefined) {
  const policy: { requiredFrom?: string } = {}
  for (const raw of (text ?? "").split("\n")) {
    const line = raw.trim()
    if (!line || line.startsWith("#")) continue
    const m = /^required_from=(\S+)$/.exec(line) ?? fail(`release-signing.conf: unknown setting ${JSON.stringify(line)}`)
    if (!RELEASE_NAME.test(m[1])) fail(`release-signing.conf: ${m[1]} is not a release name`)
    policy.requiredFrom = m[1]
  }
  return policy
}

export type ReleaseCheck = {
  keys: string
  conf?: string
  version: string
  commit?: string
  manifest?: Buffer
  signature?: string
}
// Returns the signed SHA256SUMS hash, or "unsigned" with a warning when an unsigned release is still allowed.
export function checkRelease(c: ReleaseCheck, warn: (msg: string) => void = () => {}): string {
  const keys = parsePublicKeys(c.keys)
  const { requiredFrom } = parsePolicy(c.conf)
  if (!c.manifest?.length || !c.signature?.length) {
    if (requiredFrom && compareVersions(c.version, requiredFrom) >= 0)
      fail(`release v${c.version} is not signed, and signatures are required from v${requiredFrom} on`)
    warn(
      requiredFrom
        ? `release v${c.version} is older than v${requiredFrom} and not signed; installing it only because you asked for it`
        : `release v${c.version} is not signed yet; continuing (signatures are not required yet)`,
    )
    return "unsigned"
  }
  verifySignature(keys, c.manifest, c.signature)
  const m = parseManifest(c.manifest.toString("utf8"))
  if (m.version !== c.version) fail(`the signature is for v${m.version}, not v${c.version}`)
  if (c.commit && m.commit !== c.commit) fail(`the signature is for commit ${m.commit}, not the tag's commit ${c.commit}`)
  return m.sha256sums
}

if (import.meta.main) {
  const [cmd, ...rest] = process.argv.slice(2)
  const opt: Record<string, string> = {}
  for (let i = 0; i < rest.length; i += 2) {
    if (!rest[i].startsWith("--") || rest[i + 1] === undefined) {
      console.error(`usage: see the top of ${import.meta.path}`)
      process.exit(2)
    }
    opt[rest[i].slice(2)] = rest[i + 1]
  }
  const read = (path?: string) => (path && existsSync(path) ? readFileSync(path) : undefined)
  try {
    if (cmd !== "release" || !opt.keys || !opt.version) fail("usage: release --keys FILE --version V ...")
    const keys = read(opt.keys)?.toString("utf8") ?? fail(`no key file at ${opt.keys}`)
    const out = checkRelease(
      {
        keys,
        conf: read(opt.conf)?.toString("utf8"),
        version: opt.version,
        commit: opt.commit,
        manifest: read(opt.manifest),
        signature: read(opt.signature)?.toString("utf8"),
      },
      (msg) => console.error(`! ${msg}`),
    )
    console.log(out)
  } catch (e) {
    console.error(`✗ ${(e as Error).message}`)
    process.exit(1)
  }
}
