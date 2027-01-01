# Prints the services that should be running but are not, one per line.
# Shared by the collector and the post-patch settle check.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  # Skip units whose file is gone (LOAD not-found): an upgrade that deletes an
  # active unit leaves it listed as failed until reset-failed, but nothing is
  # left to run. Debian's wtmpdb deb13u1 dropping wtmpdb-rotate.timer did this.
  systemctl --failed --no-legend --plain 2>/dev/null | awk '$2 != "not-found" {print $1}'
elif command -v rc-status >/dev/null 2>&1; then
  rc-status --crashed 2>/dev/null
fi
