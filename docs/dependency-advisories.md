# Dependency advisories

Assessments of published advisories in the dependencies Komainu ships. Each entry says whether Komainu is affected,
the evidence, and when to look again.

## node-tar 7.x (assessed 2026-12-03)

**Status: mitigated on Komainu's only path, with availability risks remaining. Not patched.** No dependency change is
possible without breaking package installs (see below). A test guards the mitigation.

**Where Komainu uses node-tar.** The Komainu binary is OpenCode v2.4.3 with Komainu's patches, and it bundles tar
7.5.22. The only runtime caller is npm package installation: plugins, provider SDKs and formatters, installed with
`@npmcli/arborist` (`packages/util/src/npm.ts`), which unpacks with pacote 21.5.1. That code runs in Komainu's main
process, not inside the shell sandbox. Install scripts are off. Registry tarballs are checked against the integrity
hash the registry publishes, so a malicious archive has to come from the package's publisher. In Komainu's own
workspace, tar 7.5.23 comes in only through the dev dependency `@opencode/plugin`; the Komainu binary provides that
package at runtime. OpenCode's other archive handling is in build scripts, not the shipped CLI.

**The advisories.** As of 2026-12-03, `npm audit` reports 20 against tar 7.5.22 and 7.5.23. pacote's extraction
filter keeps only file entries and drops every hardlink and symlink entry before node-tar acts on it.

| Group | Advisories | Status for Komainu |
|---|---|---|
| Escaping the extraction directory through link entries | GHSA-mhqm-9wj8-w7r4, GHSA-jmj2-9c5q-vw73, GHSA-hqgx-p3r3-2cfg, GHSA-gvrf-jx37-rjv5, GHSA-6wwr-g865-f46r, GHSA-4pf9-5fpx-xmr6, GHSA-3wwj-8j6r-q339, GHSA-ffhw-4r4q-5cwv | **Mitigated, not patched.** All need a link entry extracted; pacote drops them. `fork/npm-extract.test.ts` checks this on every OpenCode build. |
| Header-parsing differentials (tar and other tools read different names or contents) | GHSA-rgjp-p5j7-w36x, GHSA-qv2w-fc3h-pm27, GHSA-p96f-8xj2-g85p, GHSA-mpg7-vg3p-wc3m, GHSA-wpwg-r92p-fjjh | **Reachable, no added capability.** Exploiting them takes the package's publisher, whose code Komainu installs in order to run it. The risk is the same as installing that package at all. |
| Resource exhaustion, hangs and crashes | GHSA-7c32-79xj-j3jp, GHSA-xm6h-2993-3ch9, GHSA-9hmx-4f52-v64x, GHSA-98v3-7xjr-fg83, GHSA-72fp-85cc-g945, GHSA-25mm-r35j-6hgm | **Remaining availability risk.** A hostile package could hang or crash Komainu while it installs. Some may not be reachable through pacote (link-dependent or sync-only); they weren't reproduced. |
| PAX size `Infinity` when re-packing | GHSA-ph3c-p786-j4rp | **Patched upstream in 7.5.24, but not in the build.** Komainu never re-packs archives. |

**Fully patched dependencies: none.** Every fix except GHSA-ph3c-p786-j4rp exists only in tar 8.0.0 or later.

**Why not override tar to 8.x.** pacote 21.5.1 (OpenCode's) and 22.0.2 (latest) both require tar `^7.4.3`. With tar
8.1.0 swapped in, `pacote.extract` fails at once (`this.dest.on is not a function`), because tar 8 changed how its
extractor accepts piped input. An override would break plugin and provider installation for no security gain on
this path.

**Upstream status (checked 2026-12-03).**

| Package | Latest | Uses |
|---|---|---|
| tar | 8.1.0 | latest 7.x is 7.5.24 |
| pacote | 22.0.2 | tar `^7.4.3` |
| @npmcli/arborist | 10.0.5 | pacote `^22.0.0` |
| npm | 12.2.3 | pacote `^22.0.1` |

Re-check at each OpenCode adoption, or when an assignment touches dependencies. Adopt the fix when pacote, or the
OpenCode release Komainu builds, moves to tar 8, or when a 7.x release fixes the availability advisories.

**Look again sooner if** the guard test fails (OpenCode stopped using pacote's filter), or a node-tar advisory
affects file entries that pacote extracts.

## `bun audit` review (assessed 2026-12-27)

**Status: no dependency change.** Checked Komainu's `bun.lock`, `fork/sandbox-runtime/bun.lock` and OpenCode's `bun.lock`
at v2.6.4 (pinned) and v2.6.7. This assessment uses the advisory titles and affected ranges; nothing was reproduced.

| Package | Where | Assessment |
|---|---|---|
| cross-spawn 7.0.6: GHSA-ghv9-86vm-4v8m (critical), GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f | Komainu's `bun.lock`, through the dev dependency `@opencode/plugin` | **The binary is not affected.** OpenCode's lockfile has the patched 7.1.2 at both tags. The titles that name a platform name Windows, and Komainu builds only Linux and macOS binaries (Windows users run it in WSL, which is Linux). |
| tar: GHSA-5qxq-cgm8-6j7r, GHSA-343g-5v7x-x325 (new since the node-tar entry above) | Binary (7.5.22) | **Mitigated, not patched.** Both concern link paths. pacote's filter drops link entries, and node-tar does not hand filtered entries to the code that reserves paths. |
| tar: GHSA-9239-v992-p74f (new since the node-tar entry above) | Binary (7.5.22) | **Remaining availability risk**, as for the other resource-exhaustion advisories above. |
| glob 13.0.5, minimatch 10.2.5 (moderate, matching limits) | Binary and Komainu's `bun.lock` | **Not patched.** Comes with OpenCode's own lockfile; adopt when OpenCode moves. |
| parse5 7.3.0: GHSA-wp8c-jm64-5g84 | Komainu's `bun.lock`, through the Solid JSX compiler; also in OpenCode's | **Low exposure.** A denial of service in HTML parsing; in Komainu's workspace the parser compiles its own source. |
| zod 3.25.76: GHSA-mrhx-c7xc-m3w5 | `fork/sandbox-runtime` (the `srt` sandbox runtime) | **Low exposure.** A memory-exhaustion issue in validation; `srt` validates the settings Komainu writes. OpenCode's lockfile has the patched 4.6.7. |

**Look again** at each OpenCode adoption, or when the sandbox runtime pin changes.

## `node-forge` and newer `tar` advisories (assessed 2026-12-31)

**Status: no dependency change.** This assessment uses the titles and affected ranges from `bun audit`; nothing was
reproduced.

**node-forge 1.4.4 (`fork/sandbox-runtime`): not reached.** It comes with the sandbox runtime (`srt` 0.0.83), and
`bun audit` reports 29 advisories against it, including certificate and TLS verification bypasses. `srt` uses it only
to create a certificate authority and certificates when it terminates TLS. Komainu's `srt` settings never set
`network.tlsTerminate`, and Komainu does not run `srt`'s separate proxy-only tool. OpenCode's `bun.lock` at v2.7.0
has no `node-forge`.

The lockfile is not moved to a fixed version for now: the 1.5.0 to 1.7.0 releases were all published between
2026-12-27 and 2026-12-30, and no code Komainu runs needs them. Look again at the next sandbox runtime pin change,
and **before** enabling TLS termination or credential masking in the sandbox settings.

**tar 7.5.22 (binary): more advisories since the reviews above.** OpenCode v2.7.0 still locks 7.5.22, and the latest
7.x release is still 7.5.24.

| Advisories | Assessment |
|---|---|
| GHSA-9pfw-68pj-348w, GHSA-hjrx-998g-jwmr, GHSA-2h56-6pjq-xv8m, GHSA-p4w4-63wp-74wq, GHSA-5mp5-f8vr-fwgg, GHSA-qm2x-gh7j-rqqf, GHSA-8282-h5g3-523j, GHSA-844h-fxvq-x544 | **Reachable, no added capability**, as for the other header-parsing differentials above. |
| GHSA-fv35-hr65-fh5c | **Remaining availability risk** while a hostile package installs. |
| GHSA-5vw7-xqq4-x9hg, GHSA-q375-c72j-q2hj | Concern writing archives. Komainu never packs or re-packs them. |

## `ws` advisories (assessed 2027-01-02)

**Status: the `ws` package's code is not run. No dependency change.** This assessment uses the titles and affected
ranges from `bun audit`; nothing was reproduced.

GHSA-rx28-c24h-x234, GHSA-w7p6-25gg-jppr, GHSA-8862-65x6-997w and GHSA-25qv-j4h4-x525 are denial-of-service issues in
`ws` before 8.23.4. Komainu's `bun.lock` has 8.23.0, through the dev dependency `@opencode/plugin`. OpenCode's
`bun.lock` at v2.6.4 and v2.7.0 has 8.21.0 and 8.22.0. Bun replaces `import "ws"` with its own implementation: with
Bun 1.4.5, a stand-in `ws` package in `node_modules` was not loaded, either by `bun run` or from a `bun build --compile`
binary. Komainu's own code does not import `ws`.

**Look again** if OpenCode starts shipping a build that runs on Node.
