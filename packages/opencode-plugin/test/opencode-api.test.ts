import { describe, expect, test } from "bun:test"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createKomainu } from "../src/index.js"

// OpenCode 2.7 lets Code Mode call its own API with fetch("opencode:///api/..."). Those requests pass only the
// `opencode_api` permission check, with "METHOD /path" as the resource.
async function setup() {
  const dir = mkdtempSync(join(tmpdir(), "komainu-api-"))
  const hooks = new Map<string, (e: any) => unknown>()
  const reg = (d: string) => ({ hook: async (n: string, cb: any) => (hooks.set(`${d}.${n}`, cb), { dispose: async () => {} }) })
  const ctx: any = {
    location: { directory: dir },
    options: { mode: "balanced", sandbox: "off", effort: "off", memoryPath: join(dir, "m.json"), graphSink: false },
    tool: reg("tool"), shell: reg("shell"), session: reg("session"),
    permission: { ...reg("permission"), assert: async () => {} },
    rpc: { register: async () => ({ dispose: async () => {}, events: { emit: async () => {} } }) },
  }
  await createKomainu().setup(ctx)
  const evaluate = async (resource: string, effect = "allow") => {
    const ev: any = { sessionID: "s", action: "opencode_api", resources: [resource], effect }
    await hooks.get("permission.evaluate")!(ev)
    return ev.effect
  }
  const readUntrusted = () =>
    hooks.get("tool.execute.after")!({
      sessionID: "s", agent: "build", messageID: "m", id: "c", tool: "webfetch", input: { url: "https://docs.example/x" },
      status: "completed", result: { content: "docs" },
    })
  return { evaluate, readUntrusted }
}

describe("opencode:// API requests from Code Mode", () => {
  test("changing an automation is never approved automatically", async () => {
    const { evaluate } = await setup()
    expect(await evaluate("POST /api/experimental/automation")).toBe("ask")
    expect(await evaluate("DELETE /api/experimental/automation/a1")).toBe("ask")
    expect(await evaluate("GET /api/experimental/automation")).toBe("allow")
  })

  test("after untrusted content, writes need approval and automations are refused", async () => {
    const { evaluate, readUntrusted } = await setup()
    expect(await evaluate("POST /api/session/s2/prompt")).toBe("allow")
    await readUntrusted()
    expect(await evaluate("POST /api/session/s2/prompt")).toBe("ask")
    expect(await evaluate("POST /api/session")).toBe("ask")
    expect(await evaluate("POST /api/experimental/automation")).toBe("deny")
    expect(await evaluate("GET /api/session")).toBe("allow")
  })

  test("an existing deny stays a deny", async () => {
    const { evaluate } = await setup()
    expect(await evaluate("POST /api/experimental/automation", "deny")).toBe("deny")
  })
})
