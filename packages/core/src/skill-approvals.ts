/**
 * Approvals for skills supplied by MCP servers. OpenCode names such a skill `<server>:<name>` and versions it as
 * `sha256:` over the server, the skill's URI and every listed file's URI and digest, and its MCP client checks each
 * file it reads against those digests. Its permission request names `<id>@sha256:<hex>`, so one approval covers that
 * server's skill with exactly that content: a new version, or the same skill name from another server, asks again.
 *
 * The record lives in Komainu's settings folder (outside every workspace, so a sandboxed command can't pre-approve
 * anything) and is shared by all projects and windows. A damaged file counts as empty: everything asks again.
 */
import { closeSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { settingsDir } from "./settings.js"

export const skillApprovalsPath = () => join(settingsDir(), "skill-approvals.json")

const VERSIONED = /^[^@\s]+@sha256:[0-9a-f]{64}$/

/** The `<id>@sha256:…` resource of a remotely supplied skill in a permission request, if there is one. */
export const remoteSkillVersion = (resources: readonly string[]) => resources.find((r) => VERSIONED.test(r))

export class SkillApprovals {
  constructor(private readonly path = skillApprovalsPath()) {}

  private read(): Set<string> {
    try {
      const list: unknown = JSON.parse(readFileSync(this.path, "utf8"))
      return new Set(Array.isArray(list) ? list.filter((v): v is string => typeof v === "string" && VERSIONED.test(v)) : [])
    } catch {
      return new Set()
    }
  }

  has(version: string) {
    return VERSIONED.test(version) && this.read().has(version)
  }

  /** Records an approval. Several Komainu windows share the file, so the read-modify-write happens under a lock. */
  add(version: string) {
    if (!VERSIONED.test(version) || this.has(version)) return
    mkdirSync(dirname(this.path), { recursive: true })
    withLock(`${this.path}.lock`, () => {
      const all = this.read()
      if (all.has(version)) return
      all.add(version)
      const tmp = `${this.path}.${process.pid}.${Date.now()}.tmp`
      writeFileSync(tmp, JSON.stringify([...all].sort(), null, 2) + "\n")
      renameSync(tmp, this.path)
    })
  }
}

// An exclusive lock file. A lock older than STALE_MS belongs to a process that died mid-write and is taken over.
const STALE_MS = 10_000
const WAIT_MS = 5_000
function withLock(lock: string, fn: () => void) {
  const until = Date.now() + WAIT_MS
  for (;;) {
    try {
      closeSync(openSync(lock, "wx"))
      break
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e
      try {
        if (Date.now() - statSync(lock).mtimeMs > STALE_MS) unlinkSync(lock)
      } catch {}
      if (Date.now() > until) throw new Error(`timed out waiting for ${lock}`)
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10)
    }
  }
  try {
    fn()
  } finally {
    try {
      unlinkSync(lock)
    } catch {}
  }
}
