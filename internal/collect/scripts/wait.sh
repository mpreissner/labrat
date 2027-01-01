# labrat wait: wait up to ten minutes for package managers to exit.
busy=""
i=0
while [ "$i" -lt 120 ]; do
  busy=""
  for c in /proc/[0-9]*/comm; do
    read -r n < "$c" 2>/dev/null || continue
    case "$n" in
      # Ubuntu's unattended-upgrade-shutdown waits for shutdown all day; it
      # is not an upgrade in progress.
      unattended-upgr) grep -qa unattended-upgrade-shutdown "${c%/comm}/cmdline" 2>/dev/null || busy="$n" ;;
      apt|apt-get|aptitude|dpkg|dnf|yum|rpm|apk) busy="$n" ;;
    esac
  done
  [ -z "$busy" ] && exit 0
  sleep 5
  i=$((i + 1))
done
echo "still running: $busy" >&2
exit 1
