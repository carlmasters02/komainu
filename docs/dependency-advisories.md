# Dependency advisories

Assessments of published advisories in the dependencies Komainu ships. Each entry says whether Komainu is affected,
the evidence, and when to look again.

## node-tar 7.x (assessed 2026-12-03)

**Status: not affected in a way that matters for Komainu.** No dependency change is needed. A test guards the reason.

**The advisories.** As of 2026-12-03, `npm audit` reports 20 advisories against node-tar 7.5.22 and 7.5.23. Only
GHSA-ph3c-p786-j4rp is fixed in 7.x (7.5.24). The rest are fixed only in tar 8.0.0 or later:

- **Escaping the extraction directory through link entries.** Symlink and hardlink containment bypasses:
  GHSA-mhqm-9wj8-w7r4, GHSA-jmj2-9c5q-vw73, GHSA-hqgx-p3r3-2cfg, GHSA-gvrf-jx37-rjv5, GHSA-6wwr-g865-f46r,
  GHSA-4pf9-5fpx-xmr6, GHSA-3wwj-8j6r-q339, and the linkpath injection GHSA-ffhw-4r4q-5cwv. All of them need a
  hardlink or symlink entry to be extracted.
- **Header-parsing differentials**, where tar and other tools read different file names or contents from one archive:
  GHSA-rgjp-p5j7-w36x, GHSA-qv2w-fc3h-pm27, GHSA-p96f-8xj2-g85p, GHSA-mpg7-vg3p-wc3m, GHSA-wpwg-r92p-fjjh.
- **Resource exhaustion, hangs and crashes:** GHSA-7c32-79xj-j3jp, GHSA-xm6h-2993-3ch9, GHSA-9hmx-4f52-v64x,
  GHSA-98v3-7xjr-fg83, GHSA-72fp-85cc-g945, GHSA-25mm-r35j-6hgm, GHSA-ph3c-p786-j4rp.

**Where Komainu uses node-tar.** The Komainu binary is OpenCode v2.4.3 with Komainu's patches, and it bundles tar
7.5.22. The only runtime caller is npm package installation: plugins, provider SDKs and formatters, installed with
`@npmcli/arborist` (`packages/util/src/npm.ts`), which unpacks with pacote 21.5.1. That code runs in Komainu's main
process, not inside the shell sandbox. In Komainu's own workspace, tar 7.5.23 comes in only through the dev dependency
`@opencode/plugin`; the Komainu binary provides that package at runtime. OpenCode's other archive handling is in build scripts, not the shipped CLI.

**Why it isn't exploitable through that path.**

- pacote's extraction filter keeps only file entries. Every hardlink and symlink entry is dropped before node-tar
  acts on it, so the whole escape group can't be reached. `fork/npm-extract.test.ts` checks this against each
  OpenCode build. With the filter removed, the test fails.
- The parsing and exhaustion bugs need an archive from the package's publisher. For registry packages, pacote checks
  the tarball against the integrity hash the registry publishes. Komainu installs these packages to run their code
  (with install scripts off), so a malicious publisher already has more than these bugs offer. The remaining risk is
  that a hostile package hangs or crashes Komainu while it is being installed.

**Why not override tar to 8.x.** pacote 21.5.1 (OpenCode's) and 22.0.2 (latest) both require tar `^7.4.3`. With tar
8.1.0 swapped in, `pacote.extract` fails at once (`this.dest.on is not a function`), because tar 8 changed how its
extractor accepts piped input. An override would break plugin and provider installation for no security gain on
this path.

**Look again when** pacote or `@npmcli/arborist` moves to tar 8, OpenCode stops using pacote's filter (the guard test
fails), or a node-tar advisory affects file entries that pacote extracts.
