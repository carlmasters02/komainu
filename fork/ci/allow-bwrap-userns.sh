#!/usr/bin/env bash
# CI only. Ubuntu 24.04 stops unprivileged programs from creating user namespaces unless an AppArmor profile allows
# it, and the sandbox (bwrap, under srt) needs one. This allows it for /usr/bin/bwrap alone, which is Ubuntu's
# per-program route, instead of turning the restriction off for every program (the system-wide sysctl). It changes
# only the throwaway runner, and changes no workflow permissions.
set -euo pipefail
if [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" != 1 ]; then
  echo "user namespaces aren't restricted on this runner; nothing to do"
  exit 0
fi
[ "$(command -v bwrap)" = /usr/bin/bwrap ] || { echo "✗ expected bwrap at /usr/bin/bwrap" >&2; exit 1; }
sudo tee /etc/apparmor.d/komainu-ci-bwrap >/dev/null <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>

profile komainu-ci-bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
}
PROFILE
sudo apparmor_parser -r /etc/apparmor.d/komainu-ci-bwrap
echo "✓ user namespaces allowed for /usr/bin/bwrap only; the restriction stays on for everything else:" \
  "kernel.apparmor_restrict_unprivileged_userns=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
