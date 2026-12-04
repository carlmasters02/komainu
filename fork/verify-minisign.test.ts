import { describe, expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { checkRelease, compareVersions, parseKeyFile, parseKnownReleases, parseManifest, parsePolicy, parsePublicKeys, rememberRevoked, verifySignature } from "./verify-minisign"
import { manifest, testKey } from "./testdata/minisign/sign"

// Vectors made with minisign 0.11 and a throwaway TEST key whose secret half was destroyed (see testdata/minisign).
const dir = join(import.meta.dir, "testdata", "minisign")
const vec = (f: string) => readFileSync(join(dir, f))
const pub = vec("test.pub").toString()
const msg = vec("RELEASE.txt")
const sig = vec("RELEASE.txt.minisig").toString()
const legacy = vec("RELEASE.txt.legacy.minisig").toString()
const keys = parsePublicKeys(pub)
const SUMS = "e0b3a7e5d36bc1d2bd2c4ea6e3d39d42e8d8b81d56a1ad4f5f1fff8d0ec0d8a1"
const COMMIT = "0123456789abcdef0123456789abcdef01234567"

// Flips one base64 character on a line, keeping the line valid base64 of the same length.
const flip = (text: string, line: number, at = 20) => {
  const lines = text.split("\n")
  const ch = lines[line][at]
  lines[line] = lines[line].slice(0, at) + (ch === "A" ? "B" : "A") + lines[line].slice(at + 1)
  return lines.join("\n")
}

describe("minisign signatures made by minisign itself", () => {
  test("accepts the prehashed (default) format", () => {
    expect(verifySignature(keys, msg, sig)).toEqual({ keyId: "4B3908BAB88BDBA1", trustedComment: "TEST vector (prehashed)" })
  })
  test("refuses the legacy format, even when its signature is valid", () => {
    expect(() => verifySignature(keys, msg, legacy)).toThrow("not in minisign's current (prehashed) format")
  })
  test("rejects a changed file", () => {
    const changed = Buffer.from(msg.toString().replace("9.9.9-komainu.1", "9.9.9-komainu.2"))
    expect(() => verifySignature(keys, changed, sig)).toThrow("signature does not match")
  })
  test("rejects a changed signature or trusted comment", () => {
    expect(() => verifySignature(keys, msg, flip(sig, 1, 40))).toThrow("signature does not match")
    expect(() => verifySignature(keys, msg, sig.replace("(prehashed)", "(prehashed!)"))).toThrow("trusted comment was altered")
    expect(() => verifySignature(keys, msg, flip(sig, 3))).toThrow("trusted comment was altered")
  })
  test("rejects a signature from another key, naming it", () => {
    const other = parsePublicKeys(testKey(Buffer.alloc(8, 7)).pub)
    expect(() => verifySignature(other, msg, sig)).toThrow("signed by key 4B3908BAB88BDBA1, which is not a trusted key")
  })
  test("rejects a signature whose key id was swapped for a trusted key's", () => {
    // Same key id as the trusted key but a different Ed25519 key: the id is only a hint, the key decides.
    const impostor = testKey(Buffer.from(keys[0].id, "hex"))
    expect(() => verifySignature(keys, msg, impostor.sign(msg))).toThrow("signature does not match")
  })
  test("rejects malformed files and unknown algorithms", () => {
    for (const bad of ["", "untrusted comment: x\n", sig.split("\n").slice(0, 3).join("\n"), sig.replace("trusted comment: ", "trusted: "), sig + "extra\n"])
      expect(() => verifySignature(keys, msg, bad)).toThrow("not in minisign format")
    const lines = sig.split("\n")
    const raw = Buffer.from(lines[1], "base64")
    raw.write("Xx", 0, "latin1")
    lines[1] = raw.toString("base64")
    expect(() => verifySignature(keys, msg, lines.join("\n"))).toThrow("not in minisign's current (prehashed) format")
    expect(() => verifySignature(keys, msg, sig.replace(/\n(R[^\n]+)/, "\n$1$1"))).toThrow("not valid minisign data")
  })
  test("reads several keys from one file and ignores comments", () => {
    const two = parsePublicKeys(`# rotation: new key first\n${testKey().pub}\n${pub}`)
    expect(two.length).toBe(2)
    expect(verifySignature(two, msg, sig).keyId).toBe("4B3908BAB88BDBA1")
    expect(() => parsePublicKeys("untrusted comment: nothing here\n")).toThrow("no public key")
    expect(() => parsePublicKeys("not-base64!\n")).toThrow("not valid minisign data")
  })
})

test("the test signer's output is accepted, so the updater tests exercise real verification", () => {
  const k = testKey()
  expect(() => verifySignature(parsePublicKeys(k.pub), msg, k.sign(msg, "t"))).not.toThrow()
})

describe("release manifest", () => {
  test("parses the vector", () => {
    expect(parseManifest(msg.toString())).toMatchObject({ version: "9.9.9-komainu.1", commit: COMMIT })
  })
  for (const [name, text] of [
    ["no trailing newline", manifest("1.0.0-komainu", COMMIT, SUMS).trimEnd()],
    ["wrong header", manifest("1.0.0-komainu", COMMIT, SUMS).replace("v1", "v2")],
    ["bad version", manifest("1.0.0", COMMIT, SUMS)],
    ["short commit", manifest("1.0.0-komainu", COMMIT.slice(0, 12), SUMS)],
    ["uppercase hash", manifest("1.0.0-komainu", COMMIT, SUMS.toUpperCase())],
    ["unknown field", manifest("1.0.0-komainu", COMMIT, SUMS) + "note hi\n"],
    ["repeated field", manifest("1.0.0-komainu", COMMIT, SUMS) + "version 2.0.0-komainu\n"],
    ["missing field", "komainu-release v1\nversion 1.0.0-komainu\n"],
    ["extra spaces", manifest("1.0.0-komainu", COMMIT, SUMS).replace("version ", "version  ")],
  ])
    test(`rejects ${name}`, () => expect(() => parseManifest(text)).toThrow())
})

test("orders release names", () => {
  expect(compareVersions("2.4.3-komainu", "2.4.3-komainu.1")).toBe(-1)
  expect(compareVersions("2.4.10-komainu", "2.4.9-komainu.3")).toBe(1)
  expect(compareVersions("2.4.3-komainu.0", "2.4.3-komainu")).toBe(0)
  expect(() => compareVersions("main", "2.4.3-komainu")).toThrow()
})

test("policy file: required_from only, fail closed on anything else", () => {
  expect(parsePolicy(undefined)).toEqual({})
  expect(parsePolicy("# comment\n\nrequired_from=2.5.0-komainu\n")).toEqual({ requiredFrom: "2.5.0-komainu" })
  expect(() => parsePolicy("required=yes\n")).toThrow("unknown setting")
  expect(() => parsePolicy("required_from=latest\n")).toThrow("not a release name")
})

describe("checkRelease", () => {
  const k = testKey()
  const m = Buffer.from(manifest("2.5.0-komainu", COMMIT, SUMS))
  const base = {
    keys: k.pub,
    version: "2.5.0-komainu",
    installed: "2.4.3-komainu.1",
    explicit: false,
    commit: COMMIT,
    manifest: m,
    signature: k.sign(m),
  }
  const required = "required_from=2.5.0-komainu\n"
  const unsigned = { signature: undefined }

  test("returns the signed SHA256SUMS hash", () => expect(checkRelease(base)).toBe(SUMS))
  test("fails on a bad signature even when signatures aren't required", () =>
    expect(() => checkRelease({ ...base, signature: testKey().sign(m) })).toThrow("not a trusted key"))
  test("fails when the signature is for another version (replaying an old signature)", () =>
    expect(() => checkRelease({ ...base, version: "2.5.1-komainu" })).toThrow("is for v2.5.0-komainu, not v2.5.1-komainu"))
  test("fails when the signature is for another commit", () =>
    expect(() => checkRelease({ ...base, commit: "f".repeat(40) })).toThrow("not the tag's commit"))
  test("advisory: a missing signature or manifest warns and continues", () => {
    const warned: string[] = []
    expect(checkRelease({ ...base, signature: undefined }, (w) => warned.push(w))).toBe("unsigned")
    expect(checkRelease({ ...base, manifest: undefined }, (w) => warned.push(w))).toBe("unsigned")
    expect(warned[0]).toContain("not signed yet")
  })
  test("required: a missing signature fails from required_from on", () => {
    expect(() => checkRelease({ ...base, conf: required, ...unsigned })).toThrow("signatures are required from v2.5.0-komainu")
    expect(() => checkRelease({ ...base, conf: required, version: "2.6.0-komainu", manifest: undefined })).toThrow("not signed")
  })
  test("required: a new release can't skip signing by claiming a version below required_from", () => {
    // Whoever controls GitHub picks the version number; /update even passes it on the command line.
    const conf = "required_from=3.0.0-komainu\n"
    for (const explicit of [false, true])
      expect(() => checkRelease({ ...base, conf, explicit, version: "2.9.9-komainu", ...unsigned })).toThrow("not signed")
  })
  test("required: an unsigned rollback you name must be a known release, and is held to its listed checksums", () => {
    const warned: string[] = []
    const rollback = { ...base, conf: required, explicit: true, version: "2.4.2-komainu", ...unsigned }
    // An old-looking version alone isn't enough: a tag made later, or a release with replaced files, isn't listed.
    expect(() => checkRelease(rollback)).toThrow("isn't on the list of known releases")
    expect(() => checkRelease({ ...rollback, known: `2.4.1-komainu ${COMMIT} ${SUMS}\n` })).toThrow("isn't on the list")
    expect(checkRelease({ ...rollback, known: `# list\n2.4.2-komainu ${COMMIT} ${SUMS}\n` }, (w) => warned.push(w))).toBe(SUMS)
    expect(warned[0]).toContain("checked against the list of known releases")
    // The tag must still name the known release's commit: a moved tag doesn't pass, even with the right checksums.
    expect(() => checkRelease({ ...rollback, commit: "e".repeat(40), known: `2.4.2-komainu ${COMMIT} ${SUMS}\n` })).toThrow("not the known release commit")
    // A rollback to a release from after signing started still needs its signature.
    expect(() => checkRelease({ ...rollback, installed: "2.6.0-komainu", version: "2.5.1-komainu", known: `2.5.1-komainu ${COMMIT} ${SUMS}\n` })).toThrow("not signed")
    // Not named by you (GitHub's latest): no exception, listed or not.
    expect(() => checkRelease({ ...rollback, explicit: false, known: `2.4.2-komainu ${COMMIT} ${SUMS}\n` })).toThrow("not stepping back")
  })
  test("the known-releases list is strict", () => {
    for (const bad of ["2.4.2-komainu abc\n", `2.4.2-komainu ${SUMS}\n`, `main ${COMMIT} ${SUMS}\n`, `2.4.2-komainu ${COMMIT} ${SUMS}\n2.4.2-komainu ${COMMIT} ${SUMS}\n`])
      expect(() => parseKnownReleases(bad)).toThrow("release-sums.txt")
    expect(parseKnownReleases(readFileSync(join(import.meta.dir, "release-sums.txt"), "utf8")).size).toBeGreaterThan(10)
  })
  test("never steps back to an older release that GitHub calls latest", () => {
    const old = { ...base, installed: "2.6.0-komainu" }
    expect(() => checkRelease(old)).toThrow("older than the installed v2.6.0-komainu, and isn't a rollback you asked for")
    expect(checkRelease({ ...old, explicit: true })).toBe(SUMS)
    expect(checkRelease({ ...base, installed: "2.5.0-komainu" })).toBe(SUMS) // reinstalling the same release is fine
    expect(checkRelease({ ...old, installed: undefined })).toBe(SUMS) // unknown installed version: no comparison
  })
  test("revoked keys are refused, from the key file or remembered from before", () => {
    const id = parsePublicKeys(k.pub)[0].id
    const name = Buffer.from(id, "hex").reverse().toString("hex").toUpperCase()
    expect(() => checkRelease({ ...base, keys: `${k.pub}revoked ${name}\n` })).toThrow(`key ${name}, which has been revoked`)
    expect(() => checkRelease({ ...base, revoked: [name] })).toThrow("has been revoked")
    expect(parseKeyFile(`revoked ${name}\n`)).toEqual({ keys: [], revoked: [name] })
    expect(() => parseKeyFile("revoked abc\n")).toThrow("not valid minisign data")
  })
  test("a broken policy file fails closed", () =>
    expect(() => checkRelease({ ...base, conf: "required_from=soon\n" })).toThrow())
})

test("revocations are remembered across key files and never forgotten", () => {
  const file = join(mkdtempSync(join(tmpdir(), "komainu-revoked-")), "state", "release-keys-revoked")
  expect(rememberRevoked(file, ["BBBBBBBBBBBBBBBB"])).toEqual(["BBBBBBBBBBBBBBBB"])
  expect(rememberRevoked(file, ["AAAAAAAAAAAAAAAA"])).toEqual(["AAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBB"])
  expect(rememberRevoked(file, [])).toEqual(["AAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBB"])
  writeFileSync(file, "not an id\n")
  expect(() => rememberRevoked(file, [])).toThrow("is damaged")
})
