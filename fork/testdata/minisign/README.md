# Test vectors only

`test.pub` is a throwaway TEST key made with minisign 0.11 for these vectors. Its secret key was destroyed right
after signing, so nothing can be signed with it. Never trust it for releases: the release key lives only in
`fork/release-signing.pub`. `RELEASE.txt.legacy.minisig` is in minisign's legacy format, which the verifier refuses. `sign.ts` makes in-memory
test keys for the updater tests.
