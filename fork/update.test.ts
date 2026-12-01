import { beforeEach, expect, test } from "bun:test"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

// fork/update.sh moves a git checkout only to the commit a release's tag names (never to main's newest commit),
// fast-forward only, and never accepts a local tag that disagrees with GitHub's. These tests use a local "origin"
// whose tagged and newer commits replace update.sh with a stub, so no network is needed and we can see which
// script the update carried on with.
const real = readFileSync(join(import.meta.dir, "update.sh"), "utf8")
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
const stub = (label: string) => `#!/usr/bin/env bash\necho "${label} $(git -C "$(dirname "$0")/.." rev-parse HEAD) $KOMAINU_UPDATE_PULLED $*" > "$MARK"\n`
const update = (...args: string[]) => run(join(user, "fork", "update.sh"), ...args)
const run = (script: string, ...args: string[]) =>
  Bun.spawnSync(["bash", script, ...args], {
    env: { PATH: process.env.PATH, HOME: join(dir, "home"), XDG_STATE_HOME: join(dir, "state"), MARK: mark },
    stdout: "pipe",
    stderr: "pipe",
  })
const head = () => git(user, "rev-parse", "HEAD")

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "komainu-update-"))
  origin = join(dir, "origin.git")
  user = join(dir, "user")
  mark = join(dir, "ran")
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
