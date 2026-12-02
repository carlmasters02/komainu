// TESTS ONLY. Makes throwaway minisign keys and signatures in memory, so the updater tests can sign releases for
// commits that only exist while a test runs. Real releases are signed offline with minisign (docs/release-signing.md).
// The fixed vectors beside this file come from minisign itself, and verify-minisign.test.ts checks this signer's
// output against the same verifier.
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto"

export function testKey(id = randomBytes(8)) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519")
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url")
  const pub = `untrusted comment: TEST KEY ONLY\n${Buffer.concat([Buffer.from("Ed"), id, raw]).toString("base64")}\n`
  const signFile = (message: Buffer | string, trustedComment = "TEST signature", legacy = false) => {
    const msg = Buffer.from(message)
    const sig = sign(null, legacy ? msg : createHash("blake2b512").update(msg).digest(), privateKey)
    const global = sign(null, Buffer.concat([sig, Buffer.from(trustedComment)]), privateKey)
    const head = Buffer.concat([Buffer.from(legacy ? "Ed" : "ED"), id, sig]).toString("base64")
    return `untrusted comment: TEST signature\n${head}\ntrusted comment: ${trustedComment}\n${global.toString("base64")}\n`
  }
  return { pub, sign: signFile }
}

export const manifest = (version: string, commit: string, sha256sums: string) =>
  `komainu-release v1\nversion ${version}\ncommit ${commit}\nsha256sums ${sha256sums}\n`
