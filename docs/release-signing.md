# Signed releases

Releases are checked against `SHA256SUMS`, but the checksums come from the same GitHub release. Anyone who can
publish a release (a leaked token, a compromised workflow or runner, or a takeover of the GitHub account) can publish
matching checksums too. Signing with a key kept offline closes that gap. This page compares the two candidates,
records the chosen design and lists what the owner still has to do.

## Options compared

| | minisign, offline key (chosen) | GitHub artifact attestations |
|---|---|---|
| What it proves | The owner approved this version, commit and set of checksums | This workflow built these files from this commit |
| Release published by a stolen token or a compromised runner | Stopped: the attacker can't sign | Not stopped: a run they trigger gets a valid attestation |
| GitHub account takeover | Stopped while the key stays offline | Not stopped |
| Files altered after publishing | Stopped | Stopped |
| Verifying | Built into `komainu-update`: Bun's own crypto, no new dependency, no network beyond the release | Needs `gh attestation verify` (a signed-in `gh` on every machine) or a Sigstore client added to the updater |
| Workflow changes | None | `id-token: write` and `attestations: write` on the `publish` job |
| Keys | One offline key pair, plus a backup; the owner signs each release (about a minute) | None to manage |
| Upkeep | A small verifier with fixed test vectors; key rotation now and then | GitHub's tooling and Sigstore's trust roots |

Attestations show where a file was built, which is useful, but they can't tell an approved release from one an
attacker ran through the same workflow. They could be added later as a second, independent record, as a separate
decision because they widen the `publish` job's permissions.

## How it works

1. The workflow publishes a release as today, after the owner approves it in the `release` environment.
2. On the machine that holds the key, the owner runs `fork/sign-release.sh <version>`. It takes the tag's commit and
   `SHA256SUMS` from GitHub, shows them, and on confirmation signs a manifest, `RELEASE.txt`:

   ```
   komainu-release v1
   version 2.5.0-komainu
   commit <full commit hash>
   sha256sums <sha256 of SHA256SUMS>
   ```

   It then prints the `gh release upload` command that adds `RELEASE.txt` and `RELEASE.txt.minisig` to the release.
3. `komainu-update` downloads the manifest and signature and checks them with `fork/verify-minisign.ts`, using the key
   in `fork/release-signing.pub` **of the code already installed**, before the checkout moves or any new code runs.
   The signed version must be the one requested and the signed commit the tag's commit. The new script then checks
   `SHA256SUMS` against the signed hash before using it. Installs without `.git` run the same check at download time.

The key file can list several keys, so a new key can be added before the old one is retired. Changing the key file
takes a release signed with a key users already trust.

## Modes

| Files on `main` | Behaviour |
|---|---|
| No `fork/release-signing.pub` (today) | Off: the updater behaves exactly as before |
| `release-signing.pub` only | Advisory: a signature must be valid if present; a missing one warns and continues |
| Also `fork/release-signing.conf` with `required_from=<version>` | Required from that version on: unsigned releases are refused |

A signature that is present but wrong (unknown key, altered file, another version or commit) fails in every mode.
In required mode an older, unsigned release still installs when asked for by name, with a warning, so users can roll
back. A broken `release-signing.conf` fails closed. Updaters from before this change ignore the new files, so signed
releases install everywhere.

## Owner steps (not done; each needs the owner)

1. Generate the release key on a trusted machine, password-protected, and a backup key stored separately (for example
   offline media in a safe place):
   `minisign -G -p komainu-release.pub -s ~/.minisign/komainu-release.key` (and again for the backup).
2. Open a pull request adding both public keys to `fork/release-signing.pub`. This starts advisory mode.
3. Sign each new release with `fork/sign-release.sh` and upload the two files.
4. Once a few releases are signed and users have updated, add `fork/release-signing.conf` with
   `required_from=<next version>` in a pull request.

In required mode, a release can't be installed until it is signed: sign it soon after approving it.

## Key loss or compromise

- **Lost key:** sign the next release with the backup key and replace the lost key in `fork/release-signing.pub`.
  If both are lost, users who already require signatures must reinstall from a checkout they verify by hand.
- **Compromised key:** remove it from `fork/release-signing.pub` in a release signed with the backup key, and say so
  in the release notes. Anyone who installs a release signed by the stolen key before that is exposed, so keep the
  key offline and password-protected.

## Not covered

- The first install trusts whatever `fork/release-signing.pub` it gets (trust on first use).
- A signature means the owner approved the release, not that the code is free of bugs.
- Downgrades: `komainu upgrade`, the update notice and `/update` never step back to an older release, but
  `komainu-update` run from a terminal with no version would install a signed older release that GitHub reports as
  "latest". Refusing that there too is a separate change.
- `--source` builds without `.git` aren't checked: they build the code already on disk.
