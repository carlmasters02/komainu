#!/usr/bin/env bash
# Updates Komainu to the newest release: the latest code from GitHub plus the matching `komainu` binary.
# Every OpenCode release gets a matching Komainu release once a maintainer approves it
# (.github/workflows/upstream-sync.yml), so this keeps you in step with OpenCode's fixes and security updates.
#   komainu-update                  # update to the newest release (what /update inside komainu runs)
#   komainu-update 2.3.2-komainu    # update to a specific release
#   fork/update.sh --source         # skip the prebuilt download and build from source
# Env: KOMAINU_BIN_DIR (where komainu is installed, default ~/.local/bin),
#      KOMAINU_RELEASE_BASE, KOMAINU_RELEASE_API (download and API base URLs, for testing)
# Signed releases (docs/release-signing.md) are checked once fork/release-signing.pub exists.
set -euo pipefail

FORK="$(cd "$(dirname "$0")" && pwd)"
REPO="$(dirname "$FORK")"
# Run from Komainu's own folder, not the project /update was started in (Bun reads settings from its starting folder).
cd "$REPO"
OWNER_REPO="carlmasters02/komainu"
STATE="${XDG_STATE_HOME:-$HOME/.local/state}/komainu"
PROGRESS="$STATE/update-progress.json"
FROM_SOURCE=false
WANT=""
for arg in "$@"; do
  case "$arg" in
    --source) FROM_SOURCE=true ;;
    -h|--help) sed -n '2,10p' "$FORK/update.sh"; exit 0 ;;
    *) WANT="${arg#v}" ;;
  esac
done

# What the installed code is, and whether you named the version. The first run works these out and hands them to the
# script it pulls (which carries the new release's files); anything inherited from elsewhere is dropped.
checkout_version() {
  # An install without .git updates only the binary, so its files on disk stay at the version first installed: ask the
  # installed binary instead, and fall back to the files if it can't say.
  if [ ! -d "$REPO/.git" ]; then
    local v
    v="$("${KOMAINU_BIN_DIR:-$HOME/.local/bin}/komainu" --version 2>/dev/null | sed -n 's/^komainu v\([0-9][0-9.]*-komainu\(\.[0-9][0-9]*\)\{0,1\}\)$/\1/p' | head -1 || true)"
    if [ -n "$v" ]; then printf '%s' "$v"; return 0; fi
  fi
  [ -s "$FORK/UPSTREAM" ] || return 0
  printf '%s-komainu%s' "$(sed 's/^v//' "$FORK/UPSTREAM")" "$([ -s "$FORK/REVISION" ] && printf '.%s' "$(cat "$FORK/REVISION")")"
}
if [ -z "${KOMAINU_UPDATE_PULLED:-}" ]; then
  unset KOMAINU_RELEASE_SIGNED
  KOMAINU_UPDATE_EXPLICIT=no; [ -n "$WANT" ] && KOMAINU_UPDATE_EXPLICIT=yes
  KOMAINU_UPDATE_INSTALLED="$(checkout_version)"
  export KOMAINU_UPDATE_EXPLICIT KOMAINU_UPDATE_INSTALLED
fi

# Progress: a live line in a terminal, and a small JSON file that komainu shows while /update runs.
TTY=false; [ -t 1 ] && TTY=true
progress() { # stage message
  local msg="${2//\"/\'}"
  printf '{"stage":"%s","message":"%s","at":%s}\n' "$1" "$msg" "$(date +%s)" > "$PROGRESS.tmp" && mv "$PROGRESS.tmp" "$PROGRESS"
  if $TTY; then printf '\r\033[K→ %s' "$2"; [ "$1" = live ] || printf '\n'
  elif [ "$1" != live ]; then echo "→ $2"; fi
}

# One update at a time (several komainu windows may offer it at once).
mkdir -p "$STATE"
LOCK="$STATE/update.lock"
if ! mkdir "$LOCK" 2>/dev/null; then
  if [ -n "$(find "$LOCK" -maxdepth 0 -mmin +30 2>/dev/null)" ]; then rm -rf "$LOCK"; mkdir "$LOCK"
  else echo "✗ another Komainu update is running (remove $LOCK if it is stuck)" >&2; exit 1; fi
fi
TMP="$(mktemp -d)"
cleanup() { rm -rf "$LOCK" "$TMP"; }
trap 'cleanup' EXIT
trap 'progress failed "Update failed. Run komainu-update in a terminal to see why."' ERR

# Downloads fail fast on a dead connection (under 2 KB/s for 30 s) and retry, instead of hanging forever.
CURL=(curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --speed-limit 2048 --speed-time 30)

# Signed releases (docs/release-signing.md): off until fork/release-signing.pub exists. Fetches the release's signed
# manifest and prints the SHA256SUMS hash it vouches for, or "unsigned" while an unsigned release is still allowed
# (fork/release-signing.conf decides). A bad signature, or one for another version or commit, always fails.
release_check() { # [tag commit]
  local base="${KOMAINU_RELEASE_BASE:-https://github.com/$OWNER_REPO/releases/download}/v$WANT" f
  for f in RELEASE.txt RELEASE.txt.minisig; do # a few hundred bytes each
    "${CURL[@]}" --max-filesize 65536 -o "$TMP/$f" "$base/$f" 2>/dev/null || rm -f "$TMP/$f"
  done
  # From Komainu's own folder: Bun reads config (bunfig.toml, .env) from the folder it starts in, which here would
  # otherwise be wherever the update was started.
  (cd "$FORK" && bun ./verify-minisign.ts release --keys "$FORK/release-signing.pub" --conf "$FORK/release-signing.conf" \
    --version "$WANT" --installed "${KOMAINU_UPDATE_INSTALLED:-}" --explicit "${KOMAINU_UPDATE_EXPLICIT:-no}" \
    --revoked "$STATE/release-keys-revoked" --known "$FORK/release-sums.txt" ${1:+--commit "$1"} \
    --manifest "$TMP/RELEASE.txt" --signature "$TMP/RELEASE.txt.minisig")
}

latest_release() {
  "${CURL[@]}" -H 'accept: application/vnd.github+json' \
    "${KOMAINU_RELEASE_API:-https://api.github.com}/repos/$OWNER_REPO/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1 || true
}
if [ -z "$WANT" ]; then
  WANT="$(latest_release)"
# /update names the version GitHub calls latest, so a named version only counts as your own choice (a possible
# rollback) when it isn't GitHub's latest. If that can't be checked, it doesn't count. Only matters once a key exists.
elif [ -z "${KOMAINU_UPDATE_PULLED:-}" ] && [ -s "$FORK/release-signing.pub" ]; then
  latest="$(latest_release)"
  if [ -z "$latest" ] || [ "$latest" = "$WANT" ]; then KOMAINU_UPDATE_EXPLICIT=no; fi
fi

# The code moves only to the commit that release's tag names, never to whatever main holds right now, so the
# script that carries on below and the plugin always match a published release. Fast-forward only.
if [ -d "$REPO/.git" ] && [ -z "${KOMAINU_UPDATE_PULLED:-}" ]; then
  progress pull "Getting the Komainu code for ${WANT:-the latest release}"
  if ! [[ "$WANT" =~ ^[0-9]+\.[0-9]+\.[0-9]+-komainu(\.[0-9]+)?$ ]]; then
    if [ -n "$WANT" ]; then progress failed "$WANT is not a Komainu release name (like 2.4.2-komainu)."
    else progress failed "Could not find the latest Komainu release. Check your connection, then retry."; fi
    exit 1
  fi
  # A tag that already exists here with a different commit is never overwritten: the fetch fails instead.
  HAD_TAG="$(git -C "$REPO" rev-parse --verify --quiet "refs/tags/v$WANT" || true)"
  if ! git -C "$REPO" fetch --quiet --no-tags origin "refs/tags/v$WANT:refs/tags/v$WANT"; then
    progress failed "Could not get release v$WANT from GitHub (or it differs from the copy already here)."
    exit 1
  fi
  TARGET="$(git -C "$REPO" rev-parse --verify --quiet "refs/tags/v$WANT^{commit}")"
  # Checked with the key and checker of the code already installed, before the checkout moves or any code from the
  # new release runs, so a tampered release can't vouch for itself. The new script then checks SHA256SUMS against
  # the signed hash.
  if [ -s "$FORK/release-signing.pub" ]; then
    progress verify "Checking the signature of v$WANT"
    if ! KOMAINU_RELEASE_SIGNED="$(release_check "$TARGET")"; then
      # Don't keep a rejected tag: it would block fetching a corrected one later.
      [ -n "$HAD_TAG" ] || git -C "$REPO" tag -d "v$WANT" >/dev/null 2>&1 || true
      progress failed "Release v$WANT failed its signature check. Not updating."
      exit 1
    fi
    export KOMAINU_RELEASE_SIGNED
  fi
  if ! git -C "$REPO" merge-base --is-ancestor "$TARGET" HEAD \
    && ! git -C "$REPO" merge --ff-only --quiet "$TARGET"; then
    progress failed "Could not update $REPO to v$WANT (local changes or commits?). Commit or stash them, then retry."
    exit 1
  fi
  # Carry on with the script we just pulled, so this update already uses its newest logic.
  cleanup; trap - EXIT ERR
  args=(); $FROM_SOURCE && args+=(--source); [ -n "$WANT" ] && args+=("$WANT")
  KOMAINU_UPDATE_PULLED=1 exec "$FORK/update.sh" ${args[@]+"${args[@]}"}
fi
if [ -z "$WANT" ]; then
  WANT="$(sed 's/^v//' "$FORK/UPSTREAM")-komainu"
  if [ -s "$FORK/REVISION" ]; then WANT="$WANT.$(cat "$FORK/REVISION")"; fi
fi

progress deps "Installing plugin dependencies"
# Exactly what bun.lock lists: a lockfile that doesn't match package.json stops the update instead of resolving anew.
(cd "$REPO" && bun install --frozen-lockfile >/dev/null)

case "$(uname -s)" in Linux) OS=linux ;; Darwin) OS=darwin ;; *) OS="" ;; esac
case "$(uname -m)" in x86_64|amd64) ARCH=x64 ;; aarch64|arm64) ARCH=arm64 ;; *) ARCH="" ;; esac

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# Checks the file exists first: if curl creates it between the two stat calls, GNU `stat -f %z FILE` would print
# file-system details instead of a size and break the progress maths.
size() { [ -e "$1" ] || { echo 0; return; }; stat -c %s "$1" 2>/dev/null || stat -f %z "$1" 2>/dev/null || echo 0; }

# Fetches a file in the background and reports how far along it is.
fetch() { # url dest
  local total now pid
  total="$("${CURL[@]}" -I "$1" 2>/dev/null | tr -d '\r' | awk 'tolower($1)=="content-length:"{n=$2} END{print n+0}')"
  "${CURL[@]}" -o "$2" "$1" & pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    now=$(size "$2")
    if [ "${total:-0}" -gt 0 ]; then progress live "Downloading Komainu $WANT: $((now * 100 / total))% ($((now / 1048576)) of $((total / 1048576)) MB)"
    else progress live "Downloading Komainu $WANT: $((now / 1048576)) MB"; fi
    sleep 1
  done
  $TTY && printf '\n'
  wait "$pid"
}

stop() { progress failed "$1 Not updating."; exit 1; }

download() {
  [ -n "$OS" ] && [ -n "$ARCH" ] || return 1
  local base="${KOMAINU_RELEASE_BASE:-https://github.com/$OWNER_REPO/releases/download}/v$WANT"
  local name="komainu-$OS-$ARCH" ext=tar.gz unpack=-xzf asset expected
  # xz is about a third of the plain binary; macOS tar reads it natively, Linux needs the xz tool.
  if [ "$OS" = darwin ] || command -v xz >/dev/null; then ext=tar.xz; unpack=-xJf; fi
  # Signed releases: the checksums must be the ones the signature vouches for. Checked here when the git step above
  # didn't run (an install without .git); a mismatch stops the update rather than falling back to a source build.
  local signed="${KOMAINU_RELEASE_SIGNED-}"
  if [ -z "$signed" ] && [ -s "$FORK/release-signing.pub" ]; then
    signed="$(release_check)" || { progress failed "Release v$WANT failed its signature check. Not updating."; exit 1; }
  fi
  # A release whose checksums are vouched for (signed, or on the list of known releases) never falls back to a
  # source build: any download or checksum failure stops the update.
  local vouched=false; [ -n "$signed" ] && [ "$signed" != unsigned ] && vouched=true
  "${CURL[@]}" -o "$TMP/SHA256SUMS" "$base/SHA256SUMS" || { $vouched && stop "Could not download the checksums of v$WANT."; return 1; }
  if $vouched && [ "$(sha256 "$TMP/SHA256SUMS")" != "$signed" ]; then
    stop "The checksums of v$WANT don't match its signature (or the list of known releases)."
  fi
  asset="$name.$ext"
  if ! grep -q " \*\{0,1\}$asset\$" "$TMP/SHA256SUMS"; then asset="$name"; unpack=""; fi # older releases: plain binary
  fetch "$base/$asset" "$TMP/$asset" || { $vouched && stop "Could not download $asset."; return 1; }
  progress verify "Checking the download"
  expected="$(awk -v a="$asset" '$2 == a || $2 == "*"a {print $1}' "$TMP/SHA256SUMS")"
  if [ -z "$expected" ] || [ "$(sha256 "$TMP/$asset")" != "$expected" ]; then
    $vouched && stop "$asset doesn't match the signed checksums."
    echo "✗ checksum mismatch for $asset; not installing it" >&2; return 1
  fi
  if [ -n "$unpack" ]; then tar "$unpack" "$TMP/$asset" -C "$TMP" && mv "$TMP/komainu" "$TMP/$name"; fi
  chmod 755 "$TMP/$name"
  # Apple Silicon refuses unsigned binaries; an ad-hoc signature is enough for a binary you downloaded yourself.
  if [ "$OS" = darwin ] && command -v codesign >/dev/null; then codesign --force --sign - "$TMP/$name" >/dev/null 2>&1 || true; fi
  "$TMP/$name" --version 2>/dev/null | grep -q "$WANT" || { $vouched && stop "The downloaded binary didn't report $WANT."; echo "✗ downloaded binary did not report $WANT" >&2; return 1; }
  mkdir -p "$FORK/dist" && mv "$TMP/$name" "$FORK/dist/komainu"
}

if $FROM_SOURCE || ! download; then
  progress build "Building Komainu from source (a few minutes the first time)"
  "$FORK/build.sh" >/dev/null
fi

progress install "Installing"
"$FORK/install.sh" >/dev/null
VERSION="$("${KOMAINU_BIN_DIR:-$HOME/.local/bin}/komainu" --version 2>/dev/null | sed 's/^komainu v//' || echo "$WANT")"
progress done "Komainu updated to $VERSION. Restart komainu to use it."
$TTY && echo "  (komainu service restart, if the background service is running)"
exit 0
