#!/usr/bin/env bun
// CI only: runs the real-sandbox integration tests and fails unless every one of them ran and passed. A skipped test
// (sandbox unavailable, or a `.skip`/`.todo` left in) fails here, so the sandbox can't quietly go untested.
//   bun fork/ci/require-sandbox-tests.ts
import { mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const FILE = "packages/core/test/sandbox.integration.test.ts"
const SUITE = "srt sandbox (integration)"
const MANDATORY = 7 // raise this when adding tests to the suite; never lower it to make CI pass

const out = join(mkdtempSync(join(tmpdir(), "komainu-sbx-ci-")), "junit.xml")
const run = Bun.spawnSync(["bun", "test", FILE, "--reporter=junit", `--reporter-outfile=${out}`], {
  env: { ...process.env, KOMAINU_REQUIRE_SANDBOX: "1" },
  stdout: "inherit",
  stderr: "inherit",
})
const xml = readFileSync(out, "utf8")
const cases = [...xml.matchAll(/<testcase\b([^>]*?)(\/>|>([\s\S]*?)<\/testcase>)/g)].map((m) => ({
  name: /\bname="([^"]*)"/.exec(m[1])?.[1] ?? "",
  suite: /\bclassname="([^"]*)"/.exec(m[1])?.[1] ?? "",
  skipped: /<skipped\b/.test(m[3] ?? ""),
  failed: /<(failure|error)\b/.test(m[3] ?? ""),
}))
const suite = cases.filter((c) => c.suite.includes(SUITE) || c.name.includes(SUITE))
const ran = suite.filter((c) => !c.skipped && !c.failed)
const problems = [
  run.exitCode !== 0 && `bun test exited with ${run.exitCode}`,
  ...cases.filter((c) => c.skipped).map((c) => `skipped: ${c.name}`),
  ...cases.filter((c) => c.failed).map((c) => `failed: ${c.name}`),
  ran.length < MANDATORY && `only ${ran.length} of ${MANDATORY} mandatory real-sandbox tests passed`,
].filter(Boolean)
if (problems.length) {
  console.error(`✗ real-sandbox tests:\n  ${problems.join("\n  ")}`)
  process.exit(1)
}
console.log(`✓ all ${ran.length} real-sandbox tests ran and passed`)
