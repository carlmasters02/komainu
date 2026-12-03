import { expect, test } from "bun:test"
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join, relative } from "node:path"

// Komainu installs plugins, provider SDKs and formatters from npm in its main process (outside the shell sandbox),
// through OpenCode's @npmcli/arborist, which unpacks with pacote and node-tar. node-tar 7.x has open advisories whose
// escapes all need link entries in the archive (docs/dependency-advisories.md). Komainu relies on pacote dropping every
// hardlink and symlink entry before node-tar sees it. This checks that, against the dependencies of each OpenCode build
// in fork/.work: the release workflow builds there and runs these tests, so an upstream change that loses the filter
// stops the release. Without a build (plain CI) there is nothing to check and the test is skipped. It never skips in
// the release workflow, and a build it doesn't recognise fails instead of being passed over.
const work = join(import.meta.dir, ".work")
const trees = existsSync(work) ? readdirSync(work).filter((d) => d.startsWith("opencode-")).map((d) => join(work, d)) : []
// upstream-sync names the OpenCode tag it just built in TAG (see .github/workflows/upstream-sync.yml).
const releaseBuild = process.env.GITHUB_WORKFLOW === "upstream-sync" ? process.env.TAG || "(TAG not set)" : undefined

test("the release workflow always checks the OpenCode build it is about to ship", () => {
  if (!releaseBuild) return
  expect(trees).toContain(join(work, `opencode-${releaseBuild}`))
})

// The check above relies on how upstream-sync runs the tests; this fails if that changes, rather than letting the
// guard go quiet: the workflow's name, TAG in the test step's environment, `bun test` there, and adoption waiting for
// that step to pass.
test("upstream-sync runs this guard on the tree it built, and adopts nothing if it fails", () => {
  type Step = { name?: string; id?: string; if?: string; env?: Record<string, string>; run?: string }
  const wf = Bun.YAML.parse(readFileSync(join(import.meta.dir, "..", ".github", "workflows", "upstream-sync.yml"), "utf8")) as {
    name: string
    jobs: { build: { steps: Step[] } }
  }
  const steps = wf.jobs.build.steps
  const tests = steps.find((st) => st.id === "tests")
  expect(wf.name).toBe("upstream-sync")
  expect(tests?.env?.TAG).toBe("${{ steps.latest.outputs.latest }}")
  expect(tests?.run).toMatch(/^\s*bun run typecheck && bun test( |$)/m)
  expect(steps.find((st) => st.id === "adopt")?.if).toContain("steps.tests.outcome == 'success'")
  expect(steps.find((st) => st.id === "build")?.run).toContain('fork/build.sh "$TAG"')
})

type Entry = { name: string; type: "0" | "1" | "2"; body?: string; link?: string }
// A minimal ustar archive, gzipped like an npm tarball.
const tarball = (entries: Entry[]) => {
  const blocks = entries.flatMap((e) => {
    const body = Buffer.from(e.body ?? "")
    const h = Buffer.alloc(512)
    h.write(e.name, 0)
    h.write("0000644\0", 100)
    h.write("0000000\0", 108)
    h.write("0000000\0", 116)
    h.write(`${body.length.toString(8).padStart(11, "0")}\0`, 124)
    h.write("00000000000\0", 136)
    h.fill(" ", 148, 156)
    h.write(e.type, 156)
    h.write(e.link ?? "", 157)
    h.write("ustar\0", 257)
    h.write("00", 263)
    h.write(`${h.reduce((a, b) => a + b, 0).toString(8).padStart(6, "0")}\0 `, 148)
    return [h, body, Buffer.alloc((512 - (body.length % 512)) % 512)]
  })
  return Bun.gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]))
}

const linksIn = (root: string, skip: string) => {
  const found: string[] = []
  const walk = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name)
      if (p === skip) continue
      const st = lstatSync(p)
      if (st.isSymbolicLink() || (st.isFile() && st.nlink > 1)) found.push(relative(root, p))
      else if (st.isDirectory()) walk(p)
    }
  }
  walk(root)
  return found
}

test.skipIf(trees.length === 0)("npm packages are unpacked without any hardlink or symlink entries", async () => {
  for (const tree of trees) {
    // Fails, rather than skips, if OpenCode moves its npm installer: the guard must then be updated, not dropped.
    expect(existsSync(join(tree, "packages", "util", "src", "npm.ts"))).toBe(true)
    const arborist = dirname(realpathSync(Bun.resolveSync("@npmcli/arborist/package.json", join(tree, "packages", "util"))))
    const pacoteDir = dirname(realpathSync(Bun.resolveSync("pacote/package.json", arborist)))
    const pacote = require(pacoteDir)
    const tar = require(dirname(realpathSync(Bun.resolveSync("tar/package.json", pacoteDir))))

    const dir = mkdtempSync(join(tmpdir(), "komainu-npm-extract-"))
    const outside = join(dir, "outside")
    mkdirSync(outside)
    writeFileSync(join(outside, "secret"), "secret\n")
    const file = join(dir, "pkg.tgz")
    writeFileSync(
      file,
      tarball([
        { name: "package/package.json", type: "0", body: '{"name":"t","version":"1.0.0"}' },
        { name: "package/inside", type: "2", link: "package.json" },
        { name: "package/hard", type: "1", link: "package/package.json" },
        { name: "package/up", type: "2", link: "../../outside" },
        { name: "package/abs", type: "2", link: outside },
        { name: "package/hard-out", type: "1", link: join(outside, "secret") },
      ]),
    )

    // The archive is real: node-tar on its own creates the harmless in-package links.
    const plain = join(dir, "plain")
    mkdirSync(plain)
    await tar.x({ file, cwd: plain, strip: 1 })
    expect(linksIn(plain, "")).toContain("inside")

    // pacote, as Komainu uses it, drops them all.
    const dest = join(dir, "dest")
    await pacote.extract(`file:${file}`, dest, { cache: join(dir, "cache") })
    expect(JSON.parse(readFileSync(join(dest, "package.json"), "utf8")).name).toBe("t")
    expect(linksIn(dest, join(dest, "node_modules"))).toEqual([])
    expect([readdirSync(outside), readFileSync(join(outside, "secret"), "utf8")]).toEqual([["secret"], "secret\n"])
  }
})
