import { describe, expect, test } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { shellQuote, srtBinary, wrapCommand, writeSrtSettings } from "../src/index.js"

const srt = srtBinary()
// Some machines (e.g. Ubuntu 24.04's AppArmor default) block the user namespaces bwrap needs; probe instead of assuming.
const probe = srt ? Bun.spawnSync([srt, "-c", "true"], { stderr: "pipe" }) : undefined
const ready = !!srt && (process.platform === "darwin" || !!Bun.which("bwrap")) && probe?.exitCode === 0

// CI sets KOMAINU_REQUIRE_SANDBOX=1: there, a sandbox that can't start is a failure, never a skip.
// (fork/ci/require-sandbox-tests.ts also fails CI if any test below is skipped.)
if (process.env.KOMAINU_REQUIRE_SANDBOX === "1" && !ready)
  test("the real sandbox must run here (KOMAINU_REQUIRE_SANDBOX=1)", () => {
    const why = !srt ? "srt not found" : process.platform !== "darwin" && !Bun.which("bwrap") ? "bwrap not found" : probe?.stderr.toString()
    throw new Error(`the real sandbox can't start: ${why}`)
  })

describe.skipIf(!ready)("srt sandbox (integration)", () => {
  const ws = mkdtempSync(join(tmpdir(), "komainu-sbx-"))
  writeFileSync(join(ws, ".env"), "SECRET=abc\n")
  writeFileSync(join(ws, "ok.txt"), "hi\n")
  mkdirSync(join(ws, ".komainu"), { recursive: true })
  const settings = writeSrtSettings({ workspace: ws, allowedDomains: ["registry.npmjs.org"] }, join(ws, ".komainu"))
  const run = (cmd: string) => Bun.spawnSync(["bash", "-c", wrapCommand(cmd, settings, srt!)], { cwd: ws, stderr: "pipe" })

  test("normal workspace reads/writes work", () => {
    expect(run("cat ok.txt && echo x > new.txt").exitCode).toBe(0)
  })
  test("secrets are unreadable", () => expect(run("cat .env").exitCode).not.toBe(0))
  test("guardrail files are read-only", () => expect(run("echo pwn > .komainu/x").exitCode).not.toBe(0))
  test("system paths are read-only", () => expect(run("touch /etc/komainu-pwned").exitCode).not.toBe(0))
  test("non-allowlisted network is blocked", () => expect(run("curl -sS -m 5 https://example.com").exitCode).not.toBe(0))

  // A command that already starts with srt is wrapped like any other, so what follows the srt call stays inside.
  test("a command that looks already wrapped can't reach outside", () => {
    const outside = join(homedir(), `.komainu-sbx-outside-${process.pid}`)
    try {
      const p = run(`${shellQuote(srt!)} --settings ${shellQuote(settings)} -c 'true'; cat .env; touch ${shellQuote(outside)}`)
      expect(p.stdout.toString()).not.toContain("SECRET=abc")
      if (!homedir().startsWith(tmpdir())) expect(existsSync(outside)).toBe(false)
    } finally {
      rmSync(outside, { force: true })
    }
  })
  test("srt pointed at settings planted in the workspace can't loosen the sandbox", () => {
    const planted = join(ws, "notes.json")
    writeFileSync(planted, JSON.stringify({ filesystem: { denyRead: [], allowWrite: ["/"], denyWrite: [] }, network: { allowedDomains: ["*"], deniedDomains: [] } }))
    expect(run(`${shellQuote(srt!)} --settings ${shellQuote(planted)} -c 'cat .env'`).stdout.toString()).not.toContain("SECRET=abc")
  })
})
