# How Komainu releases are made

`.github/workflows/upstream-sync.yml` builds every Komainu release. A release reaches users only after the owner
approves it.

| Job | Token | Runs | What it does |
|---|---|---|---|
| `build` | `contents: read`, not stored in `.git/config` | the tag check, OpenCode's build and tests, the release build | Verifies a new OpenCode tag (`fork/verify-upstream-tag.sh`), builds it pinned to the verified commit (`KOMAINU_EXPECT_COMMIT`), runs the tests, builds the 4-target release files and `SHA256SUMS`, and hands them over as an artifact |
| `publish` | `contents: write` | `git`, `gh` and `sha256sum` only | Waits for approval in the `release` environment. Then it refuses if `main` moved since the build, validates the tag, commit and version, checks the 13 release files against `SHA256SUMS`, commits the adoption (`fork/UPSTREAM`, `fork/UPSTREAM_COMMIT`), pushes without force and publishes the release |
| `report` | `issues: write` | `gh issue` only | Opens the "refused" or "could not sync" issue |

The workflow's default permissions are `{}`. Every action is pinned to a full commit SHA, and no `${{ }}` expression
is expanded inside a shell script. `fork/release/workflows.test.ts` checks these properties and runs each shell step
against fakes. CI installs the sandbox runtime from `fork/sandbox-runtime/bun.lock`, the same pin `fork/install.sh`
gives users.

## The `release` environment

Settings → Environments → `release`:

- Required reviewers: the repository owner.
- "Prevent self-review" off: scheduled runs count as triggered by the owner, so with it on nobody could approve them.
- Deployment branches and tags: "Selected branches and tags", `main` only.
- No environment secrets or variables, and no wait timer.
- Administrator bypass off.

The environment must exist before this workflow is on `main`. If a job names an environment that doesn't exist,
GitHub creates it without protection and the job runs unapproved.

## What users get

`komainu-update` moves the checkout only to the commit a release's tag names (fast-forward only), never to unreleased
commits on `main`. It downloads that release's archive and checks it against `SHA256SUMS`. Plugin-only changes
therefore need a release too: bump `fork/REVISION`.

Checksums come from the same release, so they don't protect against a release published by someone who controls the
repository. Releases signed with an offline key close that gap: see [release-signing.md](release-signing.md). The
updater supports them, but they stay off until the owner adds a release key.
