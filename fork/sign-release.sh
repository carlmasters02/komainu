#!/usr/bin/env bash
# Signs a published Komainu release with the offline release key (docs/release-signing.md). Run it on the machine
# that holds the key, after approving and checking the release:
#   fork/sign-release.sh 2.4.3-komainu.1 [path/to/secret.key]    # default key: ~/.minisign/komainu-release.key
# It works out the release's commit and checksum hash itself (from GitHub, not from this checkout), shows them, and
# only signs once you confirm. It never uploads: it prints the `gh release upload` command for you to run.
set -euo pipefail
FORK="$(cd "$(dirname "$0")" && pwd)"
REPO_URL="https://github.com/carlmasters02/komainu"
V="${1#v}"
KEY="${2:-$HOME/.minisign/komainu-release.key}"
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+-komainu(\.[0-9]+)?$ ]] || { echo "usage: $0 <release, like 2.4.3-komainu.1> [key]" >&2; exit 2; }
command -v minisign >/dev/null || { echo "✗ minisign is not installed" >&2; exit 1; }
[ -s "$FORK/release-signing.pub" ] || { echo "✗ no fork/release-signing.pub to check the signature against" >&2; exit 1; }

OUT="$(mktemp -d)"
# The tag's commit, peeled if the tag is annotated.
refs="$(git ls-remote "$REPO_URL.git" "refs/tags/v$V" "refs/tags/v$V^{}")"
COMMIT="$(awk '$2 ~ /\^\{\}$/ {print $1}' <<<"$refs")"; [ -n "$COMMIT" ] || COMMIT="$(awk '{print $1; exit}' <<<"$refs")"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "✗ no tag v$V on GitHub" >&2; exit 1; }
curl -fsSL -o "$OUT/SHA256SUMS" "$REPO_URL/releases/download/v$V/SHA256SUMS"
# macOS has shasum but not sha256sum unless GNU coreutils is installed.
SUMS="$(if command -v sha256sum >/dev/null; then sha256sum "$OUT/SHA256SUMS"; else shasum -a 256 "$OUT/SHA256SUMS"; fi | cut -d' ' -f1)"
printf 'komainu-release v1\nversion %s\ncommit %s\nsha256sums %s\n' "$V" "$COMMIT" "$SUMS" > "$OUT/RELEASE.txt"

echo "Release v$V"
echo "  commit      $COMMIT"
echo "  checksums   (sha256 $SUMS)"
sed 's/^/    /' "$OUT/SHA256SUMS"
echo "Check the commit is the one you approved in the release run, and the run's own checksum output matches."
read -r -p "Sign this release? [y/N] " ok
[ "$ok" = y ] || [ "$ok" = Y ] || { echo "Not signed."; exit 1; }

minisign -S -s "$KEY" -m "$OUT/RELEASE.txt" -t "komainu v$V commit $COMMIT"
got="$(bun "$FORK/verify-minisign.ts" release --keys "$FORK/release-signing.pub" --version "$V" --installed "" --explicit yes \
  --commit "$COMMIT" \
  --manifest "$OUT/RELEASE.txt" --signature "$OUT/RELEASE.txt.minisig")"
[ "$got" = "$SUMS" ] || { echo "✗ the new signature doesn't verify against fork/release-signing.pub" >&2; exit 1; }
echo "✓ signed and verified. Upload with:"
echo "  gh release upload v$V $OUT/RELEASE.txt $OUT/RELEASE.txt.minisig -R carlmasters02/komainu"
