import { expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { join } from "node:path"

// fork/build.sh refuses a KOMAINU_EXPECT_COMMIT that isn't a full SHA or that disagrees with the commit Komainu
// adopted for the tag. Both checks run before anything is fetched, so these tests need no network.
const build = join(import.meta.dir, "build.sh")
const [adoptedTag, adoptedCommit] = readFileSync(join(import.meta.dir, "UPSTREAM_COMMIT"), "utf8").trim().split(/\s+/)
const run = (expect: string, tag = adoptedTag) =>
  Bun.spawnSync(["bash", build, tag], { env: { ...process.env, KOMAINU_EXPECT_COMMIT: expect }, stderr: "pipe", stdout: "pipe" })

for (const bad of ["abc123", "ZZ" + "0".repeat(38), "0".repeat(39), "0".repeat(41), `${"0".repeat(40)}; true`, "HEAD"]) {
  test(`refuses KOMAINU_EXPECT_COMMIT=${JSON.stringify(bad)}`, () => {
    const p = run(bad)
    expect(p.exitCode).toBe(1)
    expect(p.stderr.toString()).toContain("full 40-character commit SHA")
  })
}

test("refuses an expected commit that disagrees with the adopted one", () => {
  const other = adoptedCommit.replace(/^./, (c) => (c === "0" ? "1" : "0"))
  const p = run(other)
  expect(p.exitCode).toBe(1)
  expect(p.stderr.toString()).toContain("isn't the commit Komainu adopted")
})
