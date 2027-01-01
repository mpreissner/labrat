# labrat collector: prints @@SECTION blocks parsed by internal/collect.
# Expects LABRAT_REFRESH (1|0) to be set by the caller.
export LC_ALL=C DEBIAN_FRONTEND=noninteractive PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
: "${LABRAT_REFRESH:=1}"

sec() { echo "@@SECTION $1"; }
# rc NAME CODE records a command's exit status for the parser.
rc() { echo "@@SECTION rc_$1"; echo "$2"; }

sec os
cat /etc/os-release 2>/dev/null
ID=""; ID_LIKE=""
. /etc/os-release 2>/dev/null

fam=unknown
case " $ID $ID_LIKE " in
  *" alpine "*) fam=apk ;;
  *" debian "*|*" ubuntu "*) fam=apt ;;
  *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*) fam=dnf ;;
esac
DNF=dnf
if [ "$fam" = dnf ] && ! command -v dnf >/dev/null 2>&1; then DNF=yum; fi

sec family
echo "$fam"
sec kernel
uname -r 2>/dev/null
if command -v pveversion >/dev/null 2>&1; then
  sec pveversion
  pveversion 2>/dev/null
fi

case "$fam" in
apt)
  if [ "$LABRAT_REFRESH" = 1 ]; then
    sec refresh
    apt-get update -q 2>&1 | tail -n 15
  fi
  sec installed
  dpkg-query -W -f '${Status}\t${Package}\t${Version}\t${Source}\t${Architecture}\n' 2>/dev/null | awk -F'\t' '$1 ~ /installed$/ && $1 !~ /config-files/ {print $2"\t"$3"\t"$4"\t"$5}'
  sec updates
  out=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null); code=$?
  printf '%s\n' "$out" | grep -E '^(Inst|Remv) '
  rc updates $code
  ;;
apk)
  if [ "$LABRAT_REFRESH" = 1 ]; then
    sec refresh
    apk update 2>&1 | tail -n 15
  fi
  sec installed
  grep -E '^[PVoA]:|^$' /lib/apk/db/installed 2>/dev/null
  sec updates
  apk upgrade --simulate --no-progress 2>/dev/null
  rc updates $?
  ;;
dnf)
  if [ "$LABRAT_REFRESH" = 1 ]; then
    sec refresh
    $DNF -q makecache 2>&1 | tail -n 15
  fi
  sec installed
  rpm -qa --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\n' 2>/dev/null
  sec updates
  $DNF -q check-update 2>/dev/null
  rc updates $?
  sec advisories
  if [ "$DNF" = dnf ] && dnf --version 2>/dev/null | grep -q '^dnf5'; then
    dnf -q advisory list --with-cve 2>/dev/null
    rc advisories $?
  else
    $DNF -q updateinfo list --with-cve 2>/dev/null
    rc advisories $?
    sec advisories_sev
    $DNF -q updateinfo list 2>/dev/null
  fi
  ;;
esac

sec reboot
if [ -f /var/run/reboot-required ] || [ -f /run/reboot-required ]; then
  echo yes
elif [ "$fam" = dnf ] && command -v needs-restarting >/dev/null 2>&1; then
  needs-restarting -r >/dev/null 2>&1 || echo yes
fi

sec failed
#@@FAILED@@

sec inuse
files=$( { for p in /proc/[0-9]*; do
    readlink "$p/exe" 2>/dev/null
    awk '$6 ~ /\.so/ {print $6}' "$p/maps" 2>/dev/null
  done; } | sed 's/ (deleted)$//' | sort -u )
case "$fam" in
apt)
  for f in $files; do echo "$f"; case "$f" in /usr/*) echo "${f#/usr}" ;; esac; done \
    | xargs -r dpkg -S 2>/dev/null | grep -v '^diversion' | sed 's/: \/.*$//' | tr ',' '\n' | sed 's/^ *//; s/:.*$//' | sort -u
  ;;
dnf)
  echo "$files" | xargs -r rpm -qf --qf '%{NAME}\n' 2>/dev/null | grep -v ' ' | sort -u
  ;;
apk)
  echo "$files" | xargs -r apk info --who-owns 2>/dev/null | sed -n 's/.* is owned by //p' | sort -u
  ;;
esac

sec services
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}'
elif command -v rc-status >/dev/null 2>&1; then
  rc-status -s 2>/dev/null | awk '/started/ {print $1}'
fi

# The uid map tells a privileged LXC (identity map) from an unprivileged one.
sec uidmap
cat /proc/self/uid_map 2>/dev/null

# Containers, one block per runtime (docker, rootful podman). Each block
# opens with @@RUNTIME; errors go on @@ERR lines. podman accepts docker's
# inspect templates. A docker command that is podman's shim is skipped.
ctr() {
  rt=$1
  sec containers
  echo "@@RUNTIME $rt"
  if ! $rt info >/dev/null 2>&1; then
    if [ "$rt" = docker ]; then
      echo "@@ERR docker is installed but its daemon is not reachable"
    else
      echo "@@ERR podman is installed but 'podman info' failed"
    fi
    return
  fi
  ids=$($rt ps -aq --no-trunc 2>/dev/null)
  if [ -n "$ids" ]; then
    $rt inspect --format "$(printf '{{.Id}}\t{{.Name}}\t{{.Config.Image}}\t{{.Image}}\t{{.State.Status}}\t{{index .Config.Labels "com.docker.compose.project"}}\t{{index .Config.Labels "com.docker.compose.service"}}\t{{.HostConfig.Privileged}}\t{{.HostConfig.PidMode}}\t{{.HostConfig.NetworkMode}}\t{{json .HostConfig.CapAdd}}\t{{range .Mounts}}{{.Source}} {{end}}\t{{index .Config.Labels "com.docker.compose.project.working_dir"}}\t{{index .Config.Labels "com.docker.compose.project.config_files"}}\t{{index .Config.Labels "labrat.update"}}\t{{index .Config.Labels "PODMAN_SYSTEMD_UNIT"}}\t{{index .Config.Labels "io.containers.autoupdate"}}\t{{range $k, $v := .Config.Labels}}{{$k}} {{end}}')" $ids 2>/dev/null |
    while IFS= read -r line; do
      # Appended field: 1 if every compose file still exists, 0 if one is gone.
      cf=$(printf '%s\n' "$line" | cut -f14)
      ok=
      case "$cf" in ''|'<no value>') ;; *)
        ok=1; set -f; o=$IFS; IFS=,
        for f in $cf; do [ -f "$f" ] || ok=0; done
        IFS=$o; set +f ;;
      esac
      printf '%s\t%s\n' "$line" "$ok"
    done
  fi
  sec container_images
  echo "@@RUNTIME $rt"
  if [ -n "$ids" ]; then
    imgs=$($rt inspect --format '{{.Image}}' $ids 2>/dev/null | sort -u)
    # The image config is printed whole and read by labrat: with the
    # containerd image store it is a map, and indexing a label it lacks
    # makes docker drop the image's whole line.
    [ -n "$imgs" ] && $rt image inspect --format "$(printf '{{.Id}}\t{{json .RepoTags}}\t{{json .RepoDigests}}\t{{.Os}}/{{.Architecture}}\t{{.Created}}\t{{json .Config}}')" $imgs 2>/dev/null
  fi
}
if command -v docker >/dev/null 2>&1; then
  case $(docker --version 2>/dev/null) in
    *[Pp]odman*) ;;
    *) ctr docker ;;
  esac
fi
if command -v podman >/dev/null 2>&1; then
  ctr podman
fi
sec end
