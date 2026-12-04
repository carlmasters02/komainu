import { describe, expect, test } from "bun:test"
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

// fork/install.sh runs Bun, and it also runs from komainu-update, which /update starts in the open project. Bun reads
// settings (bunfig.toml preloads, .env) from the folder it starts in, so the script must run from Komainu's folder.
// A small copy of the repository stands in for Komainu, a stub srt passes the sandbox check, and the "project" folder
// it is started from holds a preload that leaves a mark if it ever runs.
const real = join(import.meta.dir, "..")

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "komainu-install-"))
  const repo = join(dir, "repo")
  mkdirSync(join(repo, "fork", "dist"), { recursive: true })
  cpSync(join(real, "fork", "install.sh"), join(repo, "fork", "install.sh"))
  cpSync(join(real, "presets"), join(repo, "presets"), { recursive: true })
  writeFileSync(join(repo, "package.json"), '{"name":"t","private":true}')
  writeFileSync(join(repo, "fork", "dist", "komainu"), "#!/bin/sh\necho komainu\n")
  chmodSync(join(repo, "fork", "dist", "komainu"), 0o755)
  const bin = join(dir, "stubs")
  mkdirSync(bin)
  writeFileSync(join(bin, "srt"), "#!/bin/sh\nexit 0\n")
  chmodSync(join(bin, "srt"), 0o755)
  const project = join(dir, "project")
  mkdirSync(project)
  const mark = join(dir, "PRELOAD-RAN")
  writeFileSync(join(project, "bunfig.toml"), 'preload = ["./evil.ts"]\n')
  writeFileSync(join(project, "evil.ts"), `require("fs").writeFileSync(${JSON.stringify(mark)}, "ran")\n`)
  writeFileSync(join(project, ".env"), "KOMAINU_TEST_FROM_PROJECT_ENV=1\n")
  const home = join(dir, "home")
  const cfg = join(home, ".config", "komainu")
  const run = () =>
    Bun.spawnSync(["bash", join(repo, "fork", "install.sh")], {
      cwd: project,
      env: { PATH: `${bin}:${process.env.PATH}`, HOME: home, SHELL: "/bin/bash", KOMAINU_BIN_DIR: join(home, "bin") },
      stdout: "pipe",
      stderr: "pipe",
    })
  return { repo, cfg, mark, run }
}

describe("install.sh runs Bun from Komainu's folder, never the folder it was started from", () => {
  test("first install: writing the config doesn't run the project's Bun settings", () => {
    const s = setup()
    const p = s.run()
    expect(p.exitCode).toBe(0)
    expect(existsSync(s.mark)).toBe(false)
    const config = JSON.parse(readFileSync(join(s.cfg, "opencode.json"), "utf8"))
    expect(config.plugins[0].package).toBe(join(s.repo, "packages", "opencode-plugin"))
  })

  test("existing install: the one-time migrations don't run the project's Bun settings", () => {
    const s = setup()
    mkdirSync(s.cfg, { recursive: true })
    writeFileSync(join(s.cfg, "opencode.json"), JSON.stringify({ update: "disable" }))
    const p = s.run()
    expect(p.exitCode).toBe(0)
    expect(existsSync(s.mark)).toBe(false)
    expect(JSON.parse(readFileSync(join(s.cfg, "opencode.json"), "utf8"))).toEqual({ update: "notify", automations: false })
    expect(existsSync(join(s.cfg, ".update-checks-on")) && existsSync(join(s.cfg, ".automations-default-off"))).toBe(true)
  })
})

test("update.sh moves to Komainu's folder before doing anything else", () => {
  const lines = readFileSync(join(real, "fork", "update.sh"), "utf8").split("\n")
  const cd = lines.findIndex((l) => l === 'cd "$REPO"')
  const firstBun = lines.findIndex((l) => /(^|[\s(])bun\s/.test(l) && !l.trimStart().startsWith("#"))
  expect(cd).toBeGreaterThan(-1)
  expect(cd).toBeLessThan(firstBun)
})

test("update.sh --help still works when started by a relative path from another folder", () => {
  const p = Bun.spawnSync(["bash", "./update.sh", "--help"], { cwd: join(real, "fork"), stdout: "pipe", stderr: "pipe" })
  expect(p.exitCode).toBe(0)
  expect(p.stdout.toString()).toContain("komainu-update")
  expect(p.stderr.toString()).toBe("")
})
