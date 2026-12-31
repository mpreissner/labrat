# labrat apply: upgrade everything with the native package manager.
export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
ID=""; ID_LIKE=""
. /etc/os-release 2>/dev/null
set -e
case " $ID $ID_LIKE " in
  *" alpine "*)
    apk update
    apk upgrade --no-progress ;;
  *" debian "*|*" ubuntu "*)
    # Finish any dpkg run that was interrupted, and wait for a package
    # manager that is still running rather than failing on its lock.
    if [ -n "$(ls -A /var/lib/dpkg/updates 2>/dev/null)" ]; then
      dpkg --force-confdef --force-confold --configure -a
    fi
    apt-get -o DPkg::Lock::Timeout=600 update -q
    apt-get -y -q -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade ;;
  *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*)
    if command -v dnf >/dev/null 2>&1; then dnf -y upgrade; else yum -y update; fi ;;
  *) echo "unsupported platform: $ID" >&2; exit 2 ;;
esac
echo "labrat: apply finished"
