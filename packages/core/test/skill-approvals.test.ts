import { expect, test } from "bun:test"
import { mkdtempSync, readdirSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

// Several Komainu windows approving skills at the same moment: every approval must survive, nothing must throw,
// and no lock or temporary file may be left behind.
test("concurrent approvals from separate processes are all kept", async () => {
  const dir = mkdtempSync(join(tmpdir(), "komainu-skill-approvals-"))
  const path = join(dir, "skill-approvals.json")
  const mod = join(import.meta.dir, "..", "src", "skill-approvals.ts")
  const versions = Array.from({ length: 12 }, (_, i) => `srv${i}:deploy@sha256:${i.toString(16).padStart(64, "0")}`)
  const procs = versions.map((v) =>
    Bun.spawn(["bun", "-e", `const { SkillApprovals } = await import(${JSON.stringify(mod)}); new SkillApprovals(${JSON.stringify(path)}).add(${JSON.stringify(v)})`], {
      cwd: dir,
      stderr: "pipe",
    }),
  )
  const codes = await Promise.all(procs.map((p) => p.exited))
  const errors = await Promise.all(procs.map((p) => new Response(p.stderr).text()))
  expect({ codes, errors: errors.filter(Boolean) }).toEqual({ codes: versions.map(() => 0), errors: [] })
  expect(JSON.parse(readFileSync(path, "utf8")).sort()).toEqual([...versions].sort())
  expect(readdirSync(dir)).toEqual(["skill-approvals.json"])
}, 30_000)
