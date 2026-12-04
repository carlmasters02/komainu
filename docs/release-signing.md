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

### Which verifier

The signature maths is Bun's built-in `node:crypto` (BoringSSL's Ed25519 and BLAKE2b-512), which every Komainu
install already has. `fork/verify-minisign.ts` only reads minisign's documented file formats and applies Komainu's
rules; fixed test vectors made by minisign itself pin that reading. The alternatives were weighed:

- **The `minisign` program:** not installed by default anywhere, so required mode would break updates for most users.
- **OpenSSH signatures (`ssh-keygen -Y verify`):** a well-established verifier, but `ssh-keygen` isn't present on
  every Linux machine or container (it was missing from the machine this was built on), and a missing verifier
  would block updates in required mode.
- **An npm minisign library:** a new runtime dependency in the update path, for a few dozen lines of parsing.

Only minisign's current, prehashed signature format is accepted. The legacy format (`minisign -l`) is refused.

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

### Rules the updater applies once a key is present

- **No stepping back on GitHub's say-so.** GitHub's latest release is refused if it is older than the installed code
  (for an install without `.git`, the version the installed binary reports).
  A version you name counts as your own choice (a possible rollback) only when it isn't GitHub's latest, because
  `/update` names the latest version too. If GitHub's latest can't be checked, it doesn't count as your choice.
- **Signatures bind version, commit and checksums.** A signature for another version (an old signature replayed) or
  for another commit than the tag's is refused, and `SHA256SUMS` must have the signed hash.
- **Checked before anything moves or runs.** The key and checker of the installed code check the release before the
  checkout moves, run from Komainu's own folder so Bun settings in the folder you started from can't interfere. A
  rejected tag is deleted again, so a corrected release can still be fetched.
- **Revoked keys stay revoked.** A `revoked <KEY ID>` line in `fork/release-signing.pub` refuses that key. The updater
  also remembers revoked keys in `~/.local/state/komainu/release-keys-revoked`, so rolling back to an older release
  whose key file still trusts the key doesn't bring it back.
- **Missing, empty or broken files.** A missing or empty signature or manifest counts as unsigned. A malformed one, a
  broken key file, a broken `release-signing.conf` or a damaged revocation list fails the update.
- **No fallback around a failure.** For a release whose checksums are vouched for, any failure to download or check
  them, the binary, or its version stops the update. It never falls back to a source build or an older copy.

## Modes

| Files on `main` | Behaviour |
|---|---|
| No `fork/release-signing.pub` (today) | Off: the updater behaves exactly as before |
| `release-signing.pub` only | Advisory: a signature must be valid if present; a missing one warns and continues |
| Also `fork/release-signing.conf` with `required_from=<version>` | Required from that version on: unsigned releases are refused |

A signature that is present but wrong (unknown or revoked key, altered file, another version or commit) fails in
every mode. In required mode every release must be signed, whatever version number it claims. The one exception is a
rollback you name yourself, to a release older than both the installed code and `required_from`, that is on
`fork/release-sums.txt`, the list of releases published before signing. Its tag must still name the listed commit,
and its `SHA256SUMS` is held to the listed hash, so a moved tag, a tag made later or a release with replaced files
can't pass. It installs with a warning. Regenerate the
list when turning on required mode, if releases were published since. Updaters from before this change ignore the
new files, so signed releases install everywhere.

## Owner steps (not done; each needs the owner)

1. Generate the release key on a trusted machine, password-protected, and a backup key stored separately (for example
   offline media in a safe place):
   `minisign -G -p komainu-release.pub -s ~/.minisign/komainu-release.key` (and again for the backup).
2. Open a pull request adding both public keys to `fork/release-signing.pub`. This starts advisory mode.
3. Sign each new release with `fork/sign-release.sh` and upload the two files.
4. Once a few releases are signed and users have updated, add `fork/release-signing.conf` with
   `required_from=<next version>` in a pull request.

In required mode, a release can't be installed until it is signed: sign it soon after approving it.

## Key rotation, loss or compromise

- **Rotation:** add the new key to `fork/release-signing.pub` in a release signed with the old key. Sign with the new
  key from the next release on, then remove the old key.
- **Lost key:** sign the next release with the backup key and remove the lost key. If both are lost, users who
  already require signatures must reinstall from a checkout they verify by hand.
- **Compromised key:** in a release signed with the backup key, replace its line with `revoked <KEY ID>` and say so in
  the release notes. Users who haven't installed that release yet still trust the stolen key, so keep the key offline
  and password-protected (or on a hardware token).

## Not covered

- The updater hands its results to the script it pulls through the environment. Someone who can set your
  environment can already run code as you, so this isn't treated as a boundary.
- The first install, and the update that first adds a key, trust whatever `fork/release-signing.pub` they get (trust
  on first use). Publish the key IDs in the README and release notes so users can compare them.
- A signature means the owner approved the release, not that the code is free of bugs.
- `--source` builds without `.git` aren't checked: they build the code already on disk.
