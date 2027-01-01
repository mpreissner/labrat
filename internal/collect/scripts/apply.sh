# labrat apply: upgrade with the native package manager. With no package
# list, upgrade everything; with one, upgrade only those packages (and
# whatever they depend on).
#@@PACKAGES@@
export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
ID=""; ID_LIKE=""
. /etc/os-release 2>/dev/null
set -e
if [ -n "$LABRAT_PACKAGES" ]; then
  set -- $LABRAT_PACKAGES
  echo "labrat: subset $# packages"
fi
case " $ID $ID_LIKE " in
  *" alpine "*)
    if [ -n "$LABRAT_PACKAGES" ]; then echo "alpine supports full upgrades only" >&2; exit 2; fi
    apk update
    apk upgrade --no-progress ;;
  *" debian "*|*" ubuntu "*)
    # Finish any dpkg run that was interrupted, and wait for a package
    # manager that is still running rather than failing on its lock.
    if [ -n "$(ls -A /var/lib/dpkg/updates 2>/dev/null)" ]; then
      dpkg --force-confdef --force-confold --configure -a
    fi
    apt-get -o DPkg::Lock::Timeout=600 update -q
    if [ -n "$LABRAT_PACKAGES" ]; then
      apt-get -y -q -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --only-upgrade $LABRAT_PACKAGES
    else
      apt-get -y -q -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade
    fi ;;
  *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*)
    if command -v dnf >/dev/null 2>&1; then dnf -y upgrade $LABRAT_PACKAGES; else yum -y update $LABRAT_PACKAGES; fi ;;
  *) echo "unsupported platform: $ID" >&2; exit 2 ;;
esac
echo "labrat: apply finished"
