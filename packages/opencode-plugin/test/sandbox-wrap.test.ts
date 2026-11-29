import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { shellQuote as q, srtBinary, wrapCommand } from "@komainu/core"
import { createKomainu } from "../src/index.js"

// The shell hook must wrap every command, including one that already starts with srt: before, such a command was
// passed through as "already wrapped", so whatever followed the srt call (or srt pointed at other settings) ran
// outside the sandbox. A fake srt stands in for the real one: it records the command it was asked to run and runs
// nothing, so anything that does run here ran outside the sandbox. srt is found beside the running executable first,
// so the test points process.execPath into the fake's folder rather than adding an option a config file could set.
describe("shell commands are always sandboxed", () => {
  const dir = mkdtempSync(join(tmpdir(), "komainu-wrap-"))
  const bin = join(dir, "bin")
  const fake = join(bin, "srt")
  const log = join(dir, "srt-received")
  const marker = (n: string) => join(dir, `ran-outside-${n}`)
  const settings = join(dir, ".komainu", "srt-settings.json")
  const savedExecPath = process.execPath
  let hook: (e: { command: string }) => unknown

  beforeAll(async () => {
    mkdirSync(bin, { recursive: true })
    writeFileSync(fake, `#!/bin/sh\n# Fake srt: record the command, run nothing.\nprintf '%s' "$4" > ${q(log)}\n`)
    chmodSync(fake, 0o755)
    process.execPath = join(bin, "bun")
    const hooks = new Map<string, (e: any) => unknown>()
    const reg = (d: string) => ({ hook: async (n: string, cb: any) => (hooks.set(`${d}.${n}`, cb), { dispose: async () => {} }) })
    const ctx: any = {
      location: { directory: dir },
      options: { mode: "balanced", sandbox: "auto", effort: "off", memoryPath: join(dir, "m.json"), graphSink: false },
      tool: reg("tool"), shell: reg("shell"), session: reg("session"),
      permission: { ...reg("permission"), assert: async () => {} },
      rpc: { register: async () => ({ dispose: async () => {}, events: { emit: async () => {} } }) },
    }
    await createKomainu().setup(ctx)
    hook = hooks.get("shell.create.before")!
  })
  afterAll(() => {
    process.execPath = savedExecPath
    rmSync(dir, { recursive: true, force: true })
  })

  test("the fake srt is the one in use, so nothing below runs for real", () => {
    expect(srtBinary()).toBe(fake)
    expect(hook).toBeDefined()
    expect(existsSync(settings)).toBe(true)
  })

  const S = () => q(fake), R = () => q(settings)
  const touch = (n: string) => `touch ${q(marker(n))}`
  const shapes: [string, () => string][] = [
    ["a plain command", () => touch("plain")],
    ["srt prefix, then ;", () => `${S()} --settings ${R()} -c 'true'; ${touch("semicolon")}`],
    ["srt prefix, then a newline", () => `${S()} --settings ${R()} -c 'true'\n${touch("newline")}`],
    ["srt prefix, then &&", () => `${S()} --settings ${R()} -c 'true' && ${touch("and")}`],
    ["srt prefix, then ||", () => `${S()} --settings ${R()} -c 'false' || ${touch("or")}`],
    ["srt prefix with $() in its argument", () => `${S()} --settings ${R()} -c "$(${touch("subst")})true"`],
    ["srt prefix with backticks in its argument", () => `${S()} --settings ${R()} -c "\`${touch("backtick")}\`true"`],
    ["srt prefix pointing at other settings", () => `${S()} --settings ${q(join(dir, "notes.json"))} -c ${q(touch("settings"))}`],
    ["a command that is exactly Komainu's own wrapping", () => wrapCommand(touch("exact"), settings, fake)],
  ]

  for (const [name, build] of shapes) {
    test(`${name}: wrapped as a whole, nothing runs outside srt`, () => {
      const command = build()
      const e = { command, cwd: dir, timeout: 0, shell: "bash", env: {} }
      hook(e)
      expect(e.command).toBe(wrapCommand(command, settings, fake))
      rmSync(log, { force: true })
      const p = Bun.spawnSync(["bash", "-c", e.command], { cwd: dir, stderr: "pipe" })
      expect(p.exitCode).toBe(0)
      // srt received the whole original command as its one argument...
      expect(readFileSync(log, "utf8")).toBe(command)
      // ...and none of it ran outside srt.
      for (const n of ["plain", "semicolon", "newline", "and", "or", "subst", "backtick", "settings", "exact"]) expect(existsSync(marker(n))).toBe(false)
    })
  }
})
