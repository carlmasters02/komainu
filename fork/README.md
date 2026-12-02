# The Komainu harness (OpenCode + patches)

`komainu` is OpenCode with a small set of patches on top, the same model VSCodium uses for VS Code. There's no long-lived divergent fork to maintain: just patches re-applied to each upstream release.

```
fork/UPSTREAM      the OpenCode release we build on (e.g. v2.3.0)
fork/patches/      Komainu's changes, as git patches (small on purpose)
fork/build.sh      clone upstream@UPSTREAM → apply patches → build → fork/dist/komainu
fork/install.sh    install the binary to ~/.local/bin + global security config
fork/import-opencode-settings.ts   bring over MCP servers, plugins, agents… from an existing OpenCode setup
fork/design/       logo source (lion pixel art + wordmark)
```

## What the patches change
| Patch | Effect |
|---|---|
| 0001 identity | `komainu` command name; own config/data/service dirs (`~/.config/komainu`, `~/.local/share/komainu`) so it never clashes with a stock `opencode` |
| 0002 logo | guardian-lion home screen and KOMA·INU wordmark |
| 0003 hints | exit banner and "continue with `komainu -s …`" hints |

The security layers, Effort Advisor, spend tracker and `/advisor` `/spend` `/komainu` commands all live in the Komainu plugin (`packages/`), which `install.sh` enables globally, so they don't need patches at all.

## Build and install
```bash
fork/build.sh
fork/install.sh
```
The build takes about a minute the first time, then seconds. Then run `komainu` in any project (`komainu auth login` first, if you want to use your own account).

## Staying in sync with OpenCode
`.github/workflows/upstream-sync.yml` runs every hour (GitHub may delay or drop scheduled runs, so the slots are frequent):
- **New OpenCode release, patches apply, build and tests pass** → the run waits for a maintainer to approve it in the `release` environment, then bumps `fork/UPSTREAM` on main and publishes a release `vX.Y.Z-komainu` with binaries for linux-x64, linux-arm64, darwin-arm64 and darwin-x64 as `.tar.xz` (what `komainu-update` downloads, about a third of the size), `.tar.gz` (fallback when `xz` is missing) and the plain binary (for older update scripts), plus `SHA256SUMS`.
- **Patches conflict or tests fail** → an issue. Fix the patches as below and push; the push prepares the release, which publishes once approved.

Only the workflow's `publish` job can write to the repository. It runs none of OpenCode's code or Komainu's scripts: the build and tests run in a job with a read-only token, and `publish` only commits the two verified values and uploads the checked release files.

Users get it like any OpenCode update: patch `0004` makes OpenCode's updater check Komainu's latest GitHub release (the startup notice and `/update`), and install it by running `komainu-update`, which `fork/install.sh` puts next to the binary. `komainu-update` (`fork/update.sh`) moves the repo to the commit the release's tag names (fast-forward only; never to unreleased commits on main), re-runs itself from that copy, downloads and checksum-verifies the archive for the machine (downloads give up after 30 s without progress and retry; it builds from source if there is no binary or the download fails), and reinstalls. It reports progress in the terminal, and writes it to `~/.local/state/komainu/update-progress.json`, which komainu shows as toasts while `/update` runs.

Komainu-only fixes to the binary (a patch change with no new OpenCode release): put a number in `fork/REVISION` (`1`, `2`, …) and push; that publishes `vX.Y.Z-komainu.N`. The next OpenCode sync removes the file. Plugin-only changes also need a release (a `fork/REVISION` bump), because `komainu-update` only moves to released code.

## Updating the patches
```bash
fork/verify-upstream-tag.sh vX.Y.Z
fork/build.sh vX.Y.Z
cd fork/.work/opencode-vX.Y.Z
git am --3way ../../patches/*.patch
git format-patch -q vX.Y.Z -o ../../patches
echo vX.Y.Z > ../../UPSTREAM
echo "vX.Y.Z $(../../verify-upstream-tag.sh vX.Y.Z)" > ../../UPSTREAM_COMMIT
```
`verify-upstream-tag.sh` refuses a tag that isn't on OpenCode's default branch or a plain release commit on top of it (only version numbers and the changelog change); never build from a tag it refuses. `UPSTREAM_COMMIT` pins the commit the tag pointed to, and `build.sh` refuses to build that tag if it moves later.
`build.sh` shows which patch failed. When `git am` stops on a conflict, resolve it, `git add` the files and run `git am --continue`. `format-patch` then rewrites the patch files.

## Rules that keep sync cheap
- Put features in the **plugin** whenever the plugin API allows it; patch OpenCode only for things plugins can't do (branding, core behaviour).
- Keep each patch small and focused on one concern.
