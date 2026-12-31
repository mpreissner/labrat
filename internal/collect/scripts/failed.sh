# Prints the services that should be running but are not, one per line.
# Shared by the collector and the post-patch settle check.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}'
elif command -v rc-status >/dev/null 2>&1; then
  rc-status --crashed 2>/dev/null
fi
