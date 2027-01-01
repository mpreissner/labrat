# labrat apply wrapper. Upgrading qemu-guest-agent restarts the agent, and
# systemd stops every process in the agent's cgroup, including the package
# manager it started: apt dies mid-run and leaves packages unpacked but not
# configured. When this runs under the agent, run the upgrade in its own
# systemd scope instead, writing its output to a file (the pipe back to the
# agent dies with the agent). If the agent restarts anyway, labrat waits for
# the upgrade to finish and runs it again to collect a real exit status.
f=$(mktemp /var/tmp/labrat-apply.XXXXXX) || exit 1
cat >"$f" <<'LABRAT_APPLY_EOF'
#@@APPLY@@
LABRAT_APPLY_EOF
rc=0
if grep -q qemu-guest-agent /proc/self/cgroup 2>/dev/null && command -v systemd-run >/dev/null 2>&1; then
  echo "labrat: running the upgrade outside the guest agent's cgroup"
  systemd-run --quiet --scope /bin/sh "$f" >"$f.log" 2>&1 </dev/null || rc=$?
  cat "$f.log"
  rm -f "$f.log"
else
  /bin/sh "$f" || rc=$?
fi
rm -f "$f"
exit "$rc"
