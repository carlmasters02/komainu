#!/usr/bin/env bash
# CI only. Ubuntu 24.04 stops unprivileged programs from creating user namespaces unless an AppArmor profile allows
# it. GitHub's runner image also loads Ubuntu's bwrap-userns-restrict profile, which lets bwrap create the namespace
# but drops the capabilities inside it, so bwrap can't set up the isolated network the sandbox (srt) relies on.
# This swaps that one profile for a plain one that allows user namespaces for /usr/bin/bwrap alone. The system-wide
# restriction stays on for every other program, nothing else is unloaded, only this throwaway runner changes, and
# no workflow permissions change.
set -euo pipefail
if [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" != 1 ]; then
  echo "user namespaces aren't restricted on this runner; nothing to do"
  exit 0
fi
[ "$(command -v bwrap)" = /usr/bin/bwrap ] || { echo "✗ expected bwrap at /usr/bin/bwrap" >&2; exit 1; }
# Two profiles can't both attach to /usr/bin/bwrap (AppArmor then applies neither), so the shipped one goes first.
if [ -f /etc/apparmor.d/bwrap-userns-restrict ]; then
  sudo apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict
fi
sudo tee /etc/apparmor.d/komainu-ci-bwrap >/dev/null <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>

profile komainu-ci-bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
}
PROFILE
sudo apparmor_parser -r /etc/apparmor.d/komainu-ci-bwrap
bwrap --unshare-all --dev-bind / / true || { echo "✗ bwrap still can't create an isolated sandbox" >&2; exit 1; }
echo "✓ user namespaces allowed for /usr/bin/bwrap only; the restriction stays on for everything else:" \
  "kernel.apparmor_restrict_unprivileged_userns=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
