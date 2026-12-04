import { beforeEach, describe, expect, test } from "bun:test"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { createHash } from "node:crypto"
import { join } from "node:path"
import { manifest, testKey } from "./testdata/minisign/sign"

// fork/update.sh moves a git checkout only to the commit a release's tag names (never to main's newest commit),
// fast-forward only, and never accepts a local tag that disagrees with GitHub's. These tests use a local "origin"
// whose tagged and newer commits replace update.sh with a stub, so no network is needed and we can see which
// script the update carried on with.
const real = readFileSync(join(import.meta.dir, "update.sh"), "utf8")
const verifier = readFileSync(join(import.meta.dir, "verify-minisign.ts"), "utf8")
const TAG = "9.9.9-komainu"
let dir: string, origin: string, user: string, mark: string
const c: Record<string, string> = {}

const git = (cwd: string, ...args: string[]) => {
  const p = Bun.spawnSync(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main", ...args], { cwd, stdout: "pipe", stderr: "pipe" })
  if (p.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${p.stderr}`)
  return p.stdout.toString().trim()
}
const commit = (repo: string, script: string, msg: string) => {
  writeFileSync(join(repo, "fork", "update.sh"), script)
  chmodSync(join(repo, "fork", "update.sh"), 0o755)
  git(repo, "add", "-A")
  git(repo, "commit", "-q", "-m", msg)
  return git(repo, "rev-parse", "HEAD")
}
const stub = (label: string) =>
  `#!/usr/bin/env bash\necho "${label} $(git -C "$(dirname "$0")/.." rev-parse HEAD) $KOMAINU_UPDATE_PULLED $*" > "$MARK"\n` +
  `echo "\${KOMAINU_RELEASE_SIGNED-none}" > "$MARK.signed"\n`
const update = (...args: string[]) => run(join(user, "fork", "update.sh"), ...args)
let extraEnv: Record<string, string> = {}
const run = (script: string, ...args: string[]) =>
  Bun.spawnSync(["bash", script, ...args], {
    env: { PATH: process.env.PATH, HOME: join(dir, "home"), XDG_STATE_HOME: join(dir, "state"), MARK: mark, ...extraEnv },
    stdout: "pipe",
    stderr: "pipe",
  })
const head = () => git(user, "rev-parse", "HEAD")

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "komainu-update-"))
  origin = join(dir, "origin.git")
  user = join(dir, "user")
  mark = join(dir, "ran")
  // Hermetic: GitHub's "latest" comes from a local folder too (missing unless a test calls latest()).
  extraEnv = { KOMAINU_RELEASE_BASE: `file://${join(dir, "releases")}`, KOMAINU_RELEASE_API: `file://${join(dir, "api")}` }
  const seed = join(dir, "seed")
  mkdirSync(join(seed, "fork"), { recursive: true })
  mkdirSync(join(dir, "home"))
  git(dir, "init", "-q", "--bare", origin)
  git(dir, "init", "-q", seed)
  c.base = commit(seed, real, "base")
  c.release = commit(seed, stub("release"), "release")
  git(seed, "tag", `v${TAG}`)
  c.main = commit(seed, stub("main"), "newer, unreleased")
  git(seed, "push", "-q", origin, "main", `v${TAG}`)
  git(dir, "clone", "-q", "--no-tags", origin, user)
  git(user, "reset", "-q", "--hard", c.base)
})

test("moves to the release's tagged commit, not main's newest, and carries on with that script", () => {
  const p = update(TAG)
  expect(p.exitCode).toBe(0)
  expect(head()).toBe(c.release)
  expect(readFileSync(mark, "utf8").trim()).toBe(`release ${c.release} 1 ${TAG}`)
})

for (const bad of ["main", "HEAD", "9.9.9", `${TAG};true`, "../../etc", "9.9.9-komainu.x"]) {
  test(`refuses ${JSON.stringify(bad)}, which isn't a release name`, () => {
    const p = update(bad)
    expect(p.exitCode).toBe(1)
    expect(p.stdout.toString()).toContain("is not a Komainu release name")
    expect([head(), existsSync(mark)]).toEqual([c.base, false])
  })
}

test("refuses a release tag that GitHub doesn't have", () => {
  const p = update("9.9.8-komainu")
  expect(p.exitCode).toBe(1)
  expect(p.stdout.toString()).toContain("Could not get release v9.9.8-komainu")
  expect([head(), existsSync(mark)]).toEqual([c.base, false])
})

test("never trusts a local tag that names a different commit", () => {
  git(user, "tag", `v${TAG}`, c.base)
  const p = update(TAG)
  expect(p.exitCode).toBe(1)
  expect([head(), git(user, "rev-parse", `v${TAG}`), existsSync(mark)]).toEqual([c.base, c.base, false])
})

test("keeps newer code that already contains the release", () => {
  git(user, "reset", "-q", "--hard", c.main)
  // main's tracked update.sh is the stub, so run today's script from an untracked copy beside it.
  writeFileSync(join(user, "fork", "update-today.sh"), real)
  const p = run(join(user, "fork", "update-today.sh"), TAG)
  expect(p.exitCode).toBe(0)
  expect(head()).toBe(c.main)
  expect(readFileSync(mark, "utf8").trim()).toBe(`main ${c.main} 1 ${TAG}`)
})

test("stops instead of overwriting local changes", () => {
  writeFileSync(join(user, "fork", "update.sh"), real + "\n# local edit\n")
  const p = Bun.spawnSync(["bash", "-c", `cp fork/update.sh "${dir}/edited.sh" && git stash -q && cp "${dir}/edited.sh" fork/update.sh`], { cwd: user })
  expect(p.exitCode).toBe(0)
  const r = update(TAG)
  expect(r.exitCode).toBe(1)
  expect(r.stdout.toString()).toContain(`Could not update ${user} to v${TAG}`)
  expect([head(), existsSync(mark)]).toEqual([c.base, false])
})

// Signed releases (docs/release-signing.md). The key file and checker are untracked files in the user's checkout,
// standing for a release that ships them; releases are served from a local folder.
describe("signed releases", () => {
  const SUMS = createHash("sha256").update("checksums\n").digest("hex")
  const key = testKey()
  const publish = (files: Record<string, string>, version = TAG) => {
    const at = join(dir, "releases", `v${version}`)
    mkdirSync(at, { recursive: true })
    for (const [name, body] of Object.entries(files)) writeFileSync(join(at, name), body)
  }
  const signed = (version = TAG, commit = c.release, k = key) => {
    const m = manifest(version, commit, SUMS)
    return { "RELEASE.txt": m, "RELEASE.txt.minisig": k.sign(m) }
  }
  // The installed code is v9.9.8-komainu unless a test says otherwise; the release on offer is v9.9.9-komainu.
  const trust = (conf?: string, installed = "v9.9.8", keys = key.pub) => {
    writeFileSync(join(user, "fork", "verify-minisign.ts"), verifier)
    writeFileSync(join(user, "fork", "release-signing.pub"), keys)
    writeFileSync(join(user, "fork", "UPSTREAM"), `${installed}\n`)
    if (conf) writeFileSync(join(user, "fork", "release-signing.conf"), conf)
  }
  const refused = (p: ReturnType<typeof update>, why: string) => {
    expect(p.exitCode).toBe(1)
    expect(p.stdout.toString()).toContain(`Release v${TAG} failed its signature check`)
    expect(p.stderr.toString()).toContain(why)
    expect([head(), existsSync(mark)]).toEqual([c.base, false])
    // The rejected tag isn't kept, so a corrected release can still be fetched later.
    expect(git(user, "tag", "-l", `v${TAG}`)).toBe("")
  }
  const latest = (version: string) => {
    const at = join(dir, "api", "repos", "carlmasters02", "komainu", "releases")
    mkdirSync(at, { recursive: true })
    writeFileSync(join(at, "latest"), JSON.stringify({ tag_name: `v${version}` }))
    extraEnv = { ...extraEnv, KOMAINU_RELEASE_API: `file://${join(dir, "api")}` }
  }

  test("off without a key file: nothing is fetched or checked", () => {
    publish({ "RELEASE.txt": "garbage", "RELEASE.txt.minisig": "garbage" })
    expect(update(TAG).exitCode).toBe(0)
    expect(readFileSync(`${mark}.signed`, "utf8").trim()).toBe("none")
  })

  test("a valid signature moves the checkout and hands the signed checksum hash to the new script", () => {
    trust()
    publish(signed())
    const p = update(TAG)
    expect(p.exitCode).toBe(0)
    expect(head()).toBe(c.release)
    expect(readFileSync(`${mark}.signed`, "utf8").trim()).toBe(SUMS)
  })

  test("advisory: an unsigned release warns and continues", () => {
    trust()
    const p = update(TAG)
    expect(p.exitCode).toBe(0)
    expect(p.stderr.toString()).toContain("not signed yet")
    expect(readFileSync(`${mark}.signed`, "utf8").trim()).toBe("unsigned")
  })

  test("advisory still refuses a signature from an untrusted key", () => {
    trust()
    publish(signed(TAG, c.release, testKey()))
    refused(update(TAG), "which is not a trusted key")
  })

  test("refuses a signature for another commit than the tag's", () => {
    trust()
    publish(signed(TAG, c.main))
    refused(update(TAG), "not the tag's commit")
  })

  test("refuses a signature replayed from another release", () => {
    trust()
    publish(signed("9.9.8-komainu"))
    refused(update(TAG), "is for v9.9.8-komainu, not v9.9.9-komainu")
  })

  test("required: refuses an unsigned release", () => {
    trust(`required_from=${TAG}\n`)
    refused(update(TAG), "signatures are required")
  })

  test("the check runs from Komainu's folder: Bun config in the folder the update starts from can't vouch for a release", () => {
    trust("required_from=9.9.9-komainu\n")
    const caller = join(dir, "project")
    mkdirSync(caller, { recursive: true })
    writeFileSync(join(caller, "bunfig.toml"), 'preload = ["./evil.ts"]\n')
    writeFileSync(join(caller, "evil.ts"), `console.log("${"a".repeat(64)}"); process.exit(0)\n`)
    const p = Bun.spawnSync(["bash", join(user, "fork", "update.sh"), TAG], {
      cwd: caller,
      env: { PATH: process.env.PATH, HOME: join(dir, "home"), XDG_STATE_HOME: join(dir, "state"), MARK: mark, ...extraEnv },
    })
    expect(p.exitCode).toBe(1)
    expect(p.stderr.toString()).toContain("signatures are required")
    expect(existsSync(mark)).toBe(false)
  })

  test("required: a new release can't skip signing by claiming a version below required_from", () => {
    trust("required_from=10.0.0-komainu\n")
    refused(update(TAG), "signatures are required from v10.0.0-komainu")
  })

  test("required: an unsigned rollback you name installs only if it's a known release, held to its listed checksums", () => {
    trust("required_from=10.0.0-komainu\n", "v10.0.0")
    latest("10.0.0-komainu") // what you named isn't GitHub's latest, so it is your own choice
    refused(update(TAG), "isn't on the list of known releases from before signing")
    // A moved tag: listed release, right checksums, but the tag names another commit.
    writeFileSync(join(user, "fork", "release-sums.txt"), `# known\n${TAG} ${c.main} ${SUMS}\n`)
    refused(update(TAG), "not the known release commit")
    writeFileSync(join(user, "fork", "release-sums.txt"), `# known\n${TAG} ${c.release} ${SUMS}\n`)
    const p = update(TAG)
    expect(p.exitCode).toBe(0)
    expect(p.stderr.toString()).toContain("checked against the list of known releases")
    expect(readFileSync(`${mark}.signed`, "utf8").trim()).toBe(SUMS)
  })

  test("a named version that is GitHub's latest counts as latest (what /update passes): no stepping back", () => {
    trust(undefined, "v10.0.0")
    publish(signed())
    latest(TAG)
    refused(update(TAG), "older than the installed v10.0.0-komainu, and isn't a rollback you asked for")
  })

  test("if GitHub's latest can't be checked, a named older version doesn't count as your choice", () => {
    trust(undefined, "v10.0.0")
    publish(signed())
    refused(update(TAG), "not stepping back")
  })

  test("the latest release on GitHub is used and checked when no version is named", () => {
    trust()
    publish(signed())
    latest(TAG)
    const p = update()
    expect(p.exitCode).toBe(0)
    expect(readFileSync(mark, "utf8").trim()).toBe(`release ${c.release} 1 ${TAG}`)
    expect(readFileSync(`${mark}.signed`, "utf8").trim()).toBe(SUMS)
  })

  test("never steps back when GitHub's latest release is older than the installed code", () => {
    trust(undefined, "v10.0.0")
    publish(signed())
    latest(TAG)
    refused(update(), "older than the installed v10.0.0-komainu, and isn't a rollback you asked for")
  })

  test("a revoked key stays refused after an older key file trusts it again", () => {
    const keyId = Buffer.from(key.pub.split("\n")[1], "base64").subarray(2, 10).reverse().toString("hex").toUpperCase()
    trust(undefined, "v9.9.8", `${key.pub}revoked ${keyId}\n`)
    publish(signed())
    refused(update(TAG), "has been revoked")
    expect(readFileSync(join(dir, "state", "komainu", "release-keys-revoked"), "utf8")).toBe(`${keyId}\n`)
    trust(undefined, "v9.9.8", key.pub) // as if an older release, from before the revocation, were installed
    refused(update(TAG), "has been revoked")
  })


  // Installs without .git skip the step above, so the download checks the signature itself. A tiny project stands
  // in for the checkout (bun install has nothing to do), and the published SHA256SUMS isn't the signed one.
  const plain = (withKey: boolean) => {
    const root = join(dir, "plain")
    mkdirSync(join(root, "fork"), { recursive: true })
    writeFileSync(join(root, "package.json"), '{"name":"t","private":true}')
    writeFileSync(join(root, "fork", "update.sh"), real)
    writeFileSync(join(root, "fork", "verify-minisign.ts"), verifier)
    if (withKey) writeFileSync(join(root, "fork", "release-signing.pub"), key.pub)
    publish({ ...signed(), SHA256SUMS: "tampered\n" })
    return join(root, "fork", "update.sh")
  }
  test("without git: refuses checksums that don't match the signed hash, instead of building from source", () => {
    const p = run(plain(true), TAG)
    expect(p.exitCode).toBe(1)
    expect(p.stdout.toString()).toContain(`The checksums of v${TAG} don't match its signature`)
  })
  test("without git: a vouched release never falls back to a source build when its files are missing", () => {
    const script = plain(true)
    rmSync(join(dir, "releases", `v${TAG}`, "SHA256SUMS"))
    const p = run(script, TAG)
    expect(p.exitCode).toBe(1)
    expect(p.stdout.toString()).toContain(`Could not download the checksums of v${TAG}. Not updating.`)
  })

  test("without git: a vouched release stops when the binary doesn't match the signed checksums", () => {
    const script = plain(true)
    const at = join(dir, "releases", `v${TAG}`)
    const sums = `${"0".repeat(64)}  komainu-linux-x64.tar.xz\n${"0".repeat(64)}  komainu-linux-x64.tar.gz\n${"0".repeat(64)}  komainu-darwin-arm64.tar.xz\n${"0".repeat(64)}  komainu-darwin-arm64.tar.gz\n`
    const m = manifest(TAG, c.release, createHash("sha256").update(sums).digest("hex"))
    publish({ "RELEASE.txt": m, "RELEASE.txt.minisig": key.sign(m), SHA256SUMS: sums })
    for (const f of ["komainu-linux-x64.tar.xz", "komainu-linux-x64.tar.gz", "komainu-darwin-arm64.tar.xz", "komainu-darwin-arm64.tar.gz"])
      writeFileSync(join(at, f), "not the signed binary")
    const p = run(script, TAG)
    expect(p.exitCode).toBe(1)
    expect(p.stdout.toString()).toContain("doesn't match the signed checksums. Not updating.")
  })

  test("without git: a vouched release stops when its binary can't be downloaded", () => {
    const script = plain(true)
    const sums = `${"0".repeat(64)}  komainu-linux-x64.tar.xz\n${"0".repeat(64)}  komainu-linux-x64.tar.gz\n${"0".repeat(64)}  komainu-darwin-arm64.tar.xz\n${"0".repeat(64)}  komainu-darwin-arm64.tar.gz\n`
    const m = manifest(TAG, c.release, createHash("sha256").update(sums).digest("hex"))
    publish({ "RELEASE.txt": m, "RELEASE.txt.minisig": key.sign(m), SHA256SUMS: sums })
    const p = run(script, TAG)
    expect(p.exitCode).toBe(1)
    expect(p.stdout.toString()).toMatch(/Could not download komainu-[a-z0-9-]+\.tar\.(xz|gz)\. Not updating\./)
  })

  test("without git: the installed version comes from the installed binary, so latest can't step it back", () => {
    const script = plain(true)
    writeFileSync(join(dir, "plain", "fork", "UPSTREAM"), "v9.9.8\n") // the files on disk lag behind the binary
    const bin = join(dir, "home", "bin")
    mkdirSync(bin, { recursive: true })
    writeFileSync(join(bin, "komainu"), "#!/bin/sh\necho 'komainu v10.0.0-komainu'\n")
    chmodSync(join(bin, "komainu"), 0o755)
    publish(signed())
    latest(TAG)
    extraEnv = { ...extraEnv, KOMAINU_BIN_DIR: bin }
    const p = run(script)
    expect(p.exitCode).toBe(1)
    expect(p.stderr.toString()).toContain("older than the installed v10.0.0-komainu")
  })

  test("without git: ignores a signature result inherited from the environment", () => {
    extraEnv = { ...extraEnv, KOMAINU_RELEASE_SIGNED: "unsigned" }
    const p = run(plain(true), TAG)
    expect(p.exitCode).toBe(1)
    expect(p.stdout.toString()).toContain(`The checksums of v${TAG} don't match its signature`)
  })
  test("after the git step: the new script holds SHA256SUMS to the hash it was handed", () => {
    extraEnv = { ...extraEnv, KOMAINU_UPDATE_PULLED: "1", KOMAINU_RELEASE_SIGNED: SUMS, KOMAINU_UPDATE_EXPLICIT: "yes" }
    const p = run(plain(false), TAG)
    expect(p.exitCode).toBe(1)
    expect(p.stdout.toString()).toContain(`The checksums of v${TAG} don't match its signature`)
  })
})
