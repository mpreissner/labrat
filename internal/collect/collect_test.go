package collect

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

const debianOut = `@@SECTION os
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
@@SECTION family
apt
@@SECTION kernel
6.1.0-18-amd64
@@SECTION installed
libssl3	3.0.11-1~deb12u1	openssl	amd64
openssl	3.0.11-1~deb12u1		amd64
libc6	2.36-9+deb12u3	glibc	amd64
libpython3.11	3.11.2-6	python3.11 (3.11.2-6)	amd64
@@SECTION updates
Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst openssl [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst linux-image-6.1.0-20-amd64 (6.1.85-1 Debian:12.5/stable [amd64])
Remv oldpkg [1.0-1]
@@SECTION reboot
yes
@@SECTION failed
nginx.service
@@SECTION inuse
libc6
libssl3
@@SECTION services
ssh.service
nginx.service
@@SECTION end
`

func TestParseDebian(t *testing.T) {
	r := Parse(debianOut)
	if r.Family != "apt" || r.OSID() != "debian" || !r.Complete {
		t.Fatalf("family/os: %+v", r)
	}
	if r.Ecosystem() != "Debian:12" {
		t.Errorf("eco %q", r.Ecosystem())
	}
	if len(r.Packages) != 4 || r.Packages[1].Source != "openssl" || r.Packages[3].Source != "python3.11" {
		t.Errorf("packages %+v", r.Packages)
	}
	if len(r.Updates) != 4 {
		t.Fatalf("updates %+v", r.Updates)
	}
	u := r.Updates[0]
	if u.Name != "libssl3" || u.Installed != "3.0.11-1~deb12u1" || u.Candidate != "3.0.11-1~deb12u2" || u.Arch != "amd64" || !u.Security || u.Source != "openssl" {
		t.Errorf("libssl3 %+v", u)
	}
	if k := r.Updates[2]; k.Action != "install" || k.Installed != "" || k.Security {
		t.Errorf("kernel %+v", k)
	}
	if rm := r.Updates[3]; rm.Action != "remove" || rm.Installed != "1.0-1" {
		t.Errorf("remove %+v", rm)
	}
	if !r.RebootRequired || len(r.FailedServices) != 1 || !r.InUse["libssl3"] || len(r.Services) != 2 {
		t.Errorf("misc %+v", r)
	}
}

const alpineOut = `@@SECTION os
NAME="Alpine Linux"
ID=alpine
VERSION_ID=3.20.3
PRETTY_NAME="Alpine Linux v3.20"
@@SECTION family
apk
@@SECTION installed
P:libcrypto3
V:3.3.2-r0
A:x86_64
o:openssl

P:busybox
V:1.36.1-r29
A:x86_64
o:busybox

@@SECTION updates
(1/3) Upgrading libcrypto3 (3.3.2-r0 -> 3.3.2-r1)
(2/3) Upgrading busybox (1.36.1-r29 -> 1.36.1-r30)
(3/3) Installing newdep (1.0-r0)
OK: 10 MiB in 20 packages
@@SECTION inuse
busybox-1.36.1-r29
libcrypto3-3.3.2-r0
@@SECTION end
`

func TestParseAlpine(t *testing.T) {
	r := Parse(alpineOut)
	if r.Ecosystem() != "Alpine:v3.20" {
		t.Errorf("eco %q", r.Ecosystem())
	}
	if len(r.Packages) != 2 || r.Packages[0].Source != "openssl" {
		t.Errorf("pkgs %+v", r.Packages)
	}
	if len(r.Updates) != 3 || r.Updates[0].Installed != "3.3.2-r0" || r.Updates[0].Candidate != "3.3.2-r1" || r.Updates[0].Source != "openssl" {
		t.Errorf("updates %+v", r.Updates)
	}
	if r.Updates[2].Action != "install" || r.Updates[2].Candidate != "1.0-r0" {
		t.Errorf("install %+v", r.Updates[2])
	}
	if !r.InUse["busybox"] || !r.InUse["libcrypto3"] {
		t.Errorf("inuse %v", r.InUse)
	}
}

const rockyOut = `@@SECTION os
NAME="Rocky Linux"
VERSION_ID="9.4"
ID="rocky"
ID_LIKE="rhel centos fedora"
@@SECTION family
dnf
@@SECTION installed
openssl	1:3.0.7-27.el9	openssl-3.0.7-27.el9.src.rpm	x86_64
kernel-core	(none):5.14.0-427.13.1.el9_4	kernel-5.14.0-427.13.1.el9_4.src.rpm	x86_64
gpg-pubkey	(none):350d275d-6279464b	(none)	(none)
@@SECTION updates

openssl.x86_64                       1:3.0.7-28.el9_4                 baseos
kernel-core.x86_64                   5.14.0-427.16.1.el9_4            baseos
python3-a-very-long-package-name-that-wraps.noarch
                                     1.2.3-1.el9                      appstream
Obsoleting Packages
foo.x86_64   1-1   baseos
@@SECTION advisories
RLSA-2024:3501 Important/Sec. CVE-2024-1234 openssl-1:3.0.7-28.el9_4.x86_64
RLSA-2024:3502 Moderate/Sec.  CVE-2024-5678 kernel-core-5.14.0-427.16.1.el9_4.x86_64
RLSA-2024:3502 Moderate/Sec.  CVE-2024-9999 kernel-core-5.14.0-427.16.1.el9_4.x86_64
@@SECTION end
`

func TestParseRocky(t *testing.T) {
	r := Parse(rockyOut)
	if r.Ecosystem() != "Rocky Linux:9" {
		t.Errorf("eco %q", r.Ecosystem())
	}
	if len(r.Packages) != 2 || r.Packages[0].Version != "1:3.0.7-27.el9" || r.Packages[1].Version != "5.14.0-427.13.1.el9_4" || r.Packages[1].Source != "kernel" {
		t.Errorf("pkgs %+v", r.Packages)
	}
	if len(r.Updates) != 3 {
		t.Fatalf("updates %+v", r.Updates)
	}
	o := r.Updates[0]
	if o.Name != "openssl" || o.Installed != "1:3.0.7-27.el9" || o.Candidate != "1:3.0.7-28.el9_4" || o.Advisory != "RLSA-2024:3501" || o.Severity != "important" || len(o.CVEs) != 1 {
		t.Errorf("openssl %+v", o)
	}
	if k := r.Updates[1]; len(k.CVEs) != 2 || k.Severity != "moderate" {
		t.Errorf("kernel %+v", k)
	}
	if w := r.Updates[2]; w.Name != "python3-a-very-long-package-name-that-wraps" || w.Candidate != "1.2.3-1.el9" {
		t.Errorf("wrapped %+v", w)
	}
}

func TestParseWindows(t *testing.T) {
	out := "@@SECTION os\r\nID=windows\r\nNAME=\"Microsoft Windows Server 2022\"\r\nVERSION_ID=10.0.20348\r\n@@SECTION family\r\nwindows\r\n@@SECTION wu\r\n" +
		"abc-123\tKB5034439\t2024-01 Cumulative Update for Windows Server\tCritical\tSecurity Updates\tCVE-2024-0001,CVE-2024-0002\t1\r\n" +
		"def-456\tKB2267602\tSecurity Intelligence Update for Microsoft Defender\t\tDefinition Updates\t\t0\r\n@@SECTION end\r\n"
	r := Parse(out)
	if r.Family != "windows" || len(r.Updates) != 2 {
		t.Fatalf("%+v", r)
	}
	u := r.Updates[0]
	if u.KB != "KB5034439" || u.Severity != "critical" || len(u.CVEs) != 2 || !u.Reboot || !u.Security {
		t.Errorf("%+v", u)
	}
	if r.Updates[1].Reboot || r.Updates[1].Security {
		t.Errorf("%+v", r.Updates[1])
	}
	if r.Ecosystem() != "" {
		t.Error("windows has no OSV ecosystem")
	}
}

func TestEcosystem(t *testing.T) {
	cases := map[[2]string]string{
		{"ubuntu", "22.04"}:  "Ubuntu:22.04:LTS",
		{"ubuntu", "23.10"}:  "Ubuntu:23.10",
		{"almalinux", "9.3"}: "AlmaLinux:9",
		{"rhel", "9.3"}:      "",
		{"debian", ""}:       "",
	}
	for in, want := range cases {
		if got := Ecosystem(in[0], in[1]); got != want {
			t.Errorf("%v: %q want %q", in, got, want)
		}
	}
}

func TestPVEName(t *testing.T) {
	r := Parse("@@SECTION os\nID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n@@SECTION family\napt\n@@SECTION pveversion\npve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.8-2-pve)\n@@SECTION end\n")
	if r.Platform() != "proxmox" || !strings.HasPrefix(r.OSName(), "Proxmox VE 8.2.4") {
		t.Errorf("%s %s", r.Platform(), r.OSName())
	}
}

func TestScanScriptRefresh(t *testing.T) {
	if !strings.HasPrefix(ScanScript(false, true), "LABRAT_REFRESH=1\n") || !strings.HasPrefix(ScanScript(false, false), "LABRAT_REFRESH=0\n") {
		t.Error("refresh prefix")
	}
	if !strings.Contains(ScanScript(true, true), "Microsoft.Update.Session") {
		t.Error("windows script")
	}
}

func TestParseContainers(t *testing.T) {
	id := "sha256:" + strings.Repeat("b", 64)
	out := "@@SECTION family\napt\n@@SECTION containers\n" +
		"c2\t/web\tnginx:1.27\t" + id + "\trunning\tsite\tweb\n" +
		"c1\t/adhoc\tredis\t" + id + "\texited\t<no value>\t<no value>\n" +
		"c3\t/agent\tportainer/agent\t" + id + "\trunning\t\t\ttrue\thost\thost\t[\"CAP_SYS_ADMIN\"]\t/var/run/docker.sock /data \n" +
		"c4\t/plain\talpine\t" + id + "\trunning\t\t\tfalse\t\tbridge\tnull\t/srv/x \n" +
		"garbage line\n" +
		"@@SECTION container_images\n" +
		id + "\t[\"nginx:1.27\"]\t[\"nginx@sha256:cc\"]\tlinux/amd64\n" +
		"@@SECTION end\n"
	r := Parse(out)
	if !r.Docker || r.ContainerError != "" || len(r.Containers) != 4 {
		t.Fatalf("got %+v", r)
	}
	if ag := r.Containers[1]; ag.Name != "agent" || strings.Join(ag.Escape, ",") != "privileged,pid-host,net-host,docker-sock,cap-sys-admin" {
		t.Errorf("agent escape: %+v", ag)
	}
	if p := r.Containers[2]; p.Name != "plain" || len(p.Escape) != 0 {
		t.Errorf("plain escape: %+v", p)
	}
	a := r.Containers[0]
	if a.Name != "adhoc" || a.Project != "" || a.State != "exited" {
		t.Errorf("adhoc: %+v", a)
	}
	if w := r.Containers[3]; w.Name != "web" || w.ImageRef != "nginx:1.27" || w.Project != "site" || w.Service != "web" {
		t.Errorf("web: %+v", w)
	}
	if len(r.Images) != 1 || r.Images[0].RepoDigests[0] != "nginx@sha256:cc" || r.Images[0].Platform != "linux/amd64" {
		t.Errorf("images: %+v", r.Images)
	}

	r = Parse("@@SECTION containers\n@@ERR podman is not supported yet\n@@SECTION end\n")
	if !r.Docker || r.ContainerError != "podman is not supported yet" {
		t.Errorf("err: %+v", r)
	}
	if r := Parse("@@SECTION end\n"); r.Docker {
		t.Error("no containers section should not mean docker")
	}
}

func TestParseContainerCompose(t *testing.T) {
	id := "sha256:" + strings.Repeat("b", 64)
	out := "@@SECTION containers\n" +
		"c1\t/web-nginx-1\tnginx:1.27\t" + id + "\trunning\tweb\tnginx\tfalse\t\tbridge\tnull\t\t/srv/web\t/srv/web/compose.yml,/srv/web/override.yml\tfalse\t1\n" +
		"c2\t/gone-app-1\tredis:7\t" + id + "\texited\tgone\tapp\tfalse\t\tbridge\tnull\t\t/srv/gone\t/srv/gone/compose.yml\t<no value>\t0\n" +
		"@@SECTION container_images\n" +
		id + "\t[]\t[]\tlinux/amd64\t2024-06-01T10:00:00Z\t{\"Env\":[\"A=b\\tc\"],\"Labels\":{\"org.opencontainers.image.base.name\":\"docker.io/library/alpine:3.20\",\"org.opencontainers.image.base.digest\":\"sha256:base\"}}\n" +
		// containerd image store: the config is a map with no Labels key.
		"sha256:" + strings.Repeat("c", 64) + "\t[\"postgres:16-alpine\"]\t[\"postgres@sha256:cc\"]\tlinux/amd64\t2024-06-01T10:00:00Z\t{\"Cmd\":[\"postgres\"]}\n" +
		"sha256:" + strings.Repeat("d", 64) + "\t[]\t[]\tlinux/amd64\t\tnull\n" +
		"@@SECTION end\n"
	r := Parse(out)
	if len(r.Containers) != 2 {
		t.Fatalf("got %+v", r.Containers)
	}
	g, w := r.Containers[0], r.Containers[1]
	if g.Name != "gone-app-1" || !g.ComposeMissing || g.UpdateLabel != "" || g.ComposeDir != "/srv/gone" {
		t.Errorf("gone: %+v", g)
	}
	if w.ComposeMissing || w.UpdateLabel != "false" || len(w.ComposeFiles) != 2 || w.ComposeFiles[1] != "/srv/web/override.yml" {
		t.Errorf("web: %+v", w)
	}
	im := r.Images[0]
	if im.Created != "2024-06-01T10:00:00Z" || im.BaseName != "docker.io/library/alpine:3.20" || im.BaseDigest != "sha256:base" {
		t.Errorf("image: %+v", im)
	}
	if len(r.Images) != 3 {
		t.Fatalf("images: %+v", r.Images)
	}
	if pg := r.Images[1]; pg.BaseName != "" || len(pg.RepoDigests) != 1 || pg.RepoTags[0] != "postgres:16-alpine" {
		t.Errorf("image without labels: %+v", pg)
	}
}

func TestIdentityUIDMap(t *testing.T) {
	if !Parse("@@SECTION uidmap\n         0          0 4294967295\n@@SECTION end\n").IdentityUIDMap {
		t.Error("identity map should be privileged")
	}
	if Parse("@@SECTION uidmap\n         0     100000      65536\n@@SECTION end\n").IdentityUIDMap {
		t.Error("shifted map is unprivileged")
	}
	if Parse("@@SECTION end\n").IdentityUIDMap {
		t.Error("no section")
	}
}

func TestExitCodes(t *testing.T) {
	dnf := func(updRC, advRC string) string {
		return "@@SECTION os\nID=ol\nVERSION_ID=9.7\n@@SECTION family\ndnf\n@@SECTION updates\n@@SECTION rc_updates\n" + updRC +
			"\n@@SECTION advisories\n@@SECTION rc_advisories\n" + advRC + "\n@@SECTION end\n"
	}
	cases := []struct {
		name, out, wantErr, wantWarn string
	}{
		{"dnf none", dnf("0", "0"), "", ""},
		{"dnf updates", dnf("100", "0"), "", ""},
		{"dnf oom", dnf("137", "137"), "exit 137: killed, most likely out of memory", "dnf advisory lookup failed"},
		{"dnf error", dnf("1", "0"), "dnf check-update failed (exit 1)", ""},
		{"apt fail", "@@SECTION family\napt\n@@SECTION updates\n@@SECTION rc_updates\n100\n@@SECTION end\n", "apt-get dist-upgrade --simulate failed (exit 100)", ""},
		{"apk ok", "@@SECTION family\napk\n@@SECTION updates\n@@SECTION rc_updates\n0\n@@SECTION end\n", "", ""},
		{"legacy output", rockyOut, "", ""},
	}
	for _, c := range cases {
		r := Parse(c.out)
		if c.wantErr == "" && r.UpdateError != "" || !strings.Contains(r.UpdateError, c.wantErr) {
			t.Errorf("%s: UpdateError %q, want %q", c.name, r.UpdateError, c.wantErr)
		}
		w := strings.Join(r.Warnings, "|")
		if c.wantWarn == "" && w != "" || !strings.Contains(w, c.wantWarn) {
			t.Errorf("%s: warnings %q, want %q", c.name, w, c.wantWarn)
		}
	}
	if got := DescribeExit(143); got != "exit 143: killed by signal 15" {
		t.Errorf("DescribeExit(143) = %q", got)
	}
}

// The collectors and the settle check share one failed-services script.
func TestFailedScriptShared(t *testing.T) {
	for _, win := range []bool{false, true} {
		scan := ScanScript(win, false)
		if strings.Contains(scan, "@@FAILED@@") {
			t.Fatalf("windows=%v: marker not replaced", win)
		}
		body := failedSH
		if win {
			body = failedPS1
		}
		if !strings.Contains(scan, body) || !strings.Contains(FailedScript(win), body) {
			t.Fatalf("windows=%v: failed-services script not shared", win)
		}
	}
	if !strings.Contains(failedPS1, "TriggerInfo") || !strings.Contains(failedPS1, "ExitCode<>0") {
		t.Fatal("windows check should skip trigger-start and cleanly stopped services")
	}
	const filter = `$2 != "not-found" {print $1}`
	if !strings.Contains(failedSH, filter) {
		t.Fatal("linux check should skip failed units whose unit file was removed")
	}
	if awk, err := exec.LookPath("awk"); err == nil {
		in := "wtmpdb-rotate.timer not-found failed failed wtmpdb-rotate.timer\nnginx.service loaded failed failed A high performance web server\n"
		cmd := exec.Command(awk, filter)
		cmd.Stdin = strings.NewReader(in)
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != "nginx.service" {
			t.Fatalf("awk filter = %q, %v", out, err)
		}
	}
	got := ParseFailed("W32Time\r\nCDPSvc\r\n\r\n")
	if strings.Join(got, ",") != "CDPSvc,W32Time" {
		t.Fatalf("ParseFailed = %v", got)
	}
}

func TestPackageArgs(t *testing.T) {
	got, err := PackageArgs(false, []string{"libssl3", "linux-image-6.1.0-20-amd64", "libstdc++6", "libssl3", "python3.11:amd64"})
	if err != nil || strings.Join(got, " ") != "libssl3 linux-image-6.1.0-20-amd64 libstdc++6 python3.11:amd64" {
		t.Fatalf("linux args = %v, %v", got, err)
	}
	for _, bad := range []string{"", "-y", "a b", "vim;reboot", "x$(id)", "a'b", "a\nb", "*"} {
		if _, err := PackageArgs(false, []string{bad}); err == nil {
			t.Errorf("linux name %q accepted", bad)
		}
	}
	got, err = PackageArgs(true, []string{"KB5034441,KB5034439", "KB5034441", "0A1B2C3D-0000-1111-2222-333344445555"})
	if err != nil || strings.Join(got, " ") != "KB5034441 KB5034439 0a1b2c3d-0000-1111-2222-333344445555" {
		t.Fatalf("windows args = %v, %v", got, err)
	}
	for _, bad := range []string{"vim", "KB12;x", "KB", "kb123", "KB1,", "KB1'"} {
		if _, err := PackageArgs(true, []string{bad}); err == nil {
			t.Errorf("windows name %q accepted", bad)
		}
	}
}

func TestApplyScriptPackages(t *testing.T) {
	full, err := ApplyScript(false, nil)
	if err != nil || !strings.Contains(full, "LABRAT_PACKAGES=''\n") || strings.Contains(full, packagesMarker) {
		t.Fatalf("full script not spliced: %v", err)
	}
	sub, _ := ApplyScript(false, []string{"openssl", "libssl3"})
	if !strings.Contains(sub, "LABRAT_PACKAGES='openssl libssl3'\n") {
		t.Error("linux subset not spliced")
	}
	win, _ := ApplyScript(true, []string{"KB1,KB2"})
	if !strings.Contains(win, "$labratPackages = @('KB1','KB2')\n") || strings.Contains(win, packagesMarker) {
		t.Error("windows subset not spliced")
	}
	if _, err := ApplyScript(false, []string{"a;b"}); err == nil {
		t.Error("bad name spliced")
	}
}

// dnf lists a build once per enabled repo that carries it; each package is
// kept once per architecture.
func TestParseDnfCheckUpdateDedupes(t *testing.T) {
	got := ParseDnfCheckUpdate([]string{
		"crypto-policies.noarch   20260714-1.git65b74f7.0.1.el9   ol9_baseos_latest",
		"crypto-policies.noarch   20260714-1.git65b74f7.0.1.el9   ol9_baseos_mirror",
		"glibc.x86_64             2.34-200.0.1.el9                ol9_baseos_latest",
		"glibc.i686               2.34-200.0.1.el9                ol9_baseos_latest",
		"glibc.x86_64             2.34-200.0.1.el9                ol9_baseos_mirror",
	})
	var names []string
	for _, u := range got {
		names = append(names, u.Name+"."+u.Arch)
	}
	if strings.Join(names, ",") != "crypto-policies.noarch,glibc.x86_64,glibc.i686" {
		t.Fatalf("updates = %v", names)
	}
}

// The apply script runs inside the detach wrapper, which passes the inner
// script's output and exit code through.
func TestApplyScriptDetached(t *testing.T) {
	s, err := ApplyScript(false, []string{"openssl"})
	if err != nil || !strings.HasPrefix(s, detachSH[:strings.Index(detachSH, applyMarker)]) || !strings.Contains(s, "labrat apply") || strings.Contains(s, applyMarker) {
		t.Fatalf("apply script not wrapped: %v", err)
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	wrapped := strings.Replace(detachSH, applyMarker, "echo inner \"$0\"\nexit 3\n", 1)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(wrapped)
	out, err := cmd.Output()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 3 || !strings.Contains(string(out), "inner") {
		t.Fatalf("wrapper run = %q, %v; want the inner output and exit 3", out, err)
	}
}

// Ubuntu's unattended-upgrade-shutdown idles all day and must not count as a
// package manager at work.
func TestWaitScriptIgnoresShutdownHelper(t *testing.T) {
	if !strings.Contains(WaitScript(), "unattended-upgrade-shutdown") {
		t.Error("wait script treats unattended-upgrade-shutdown as busy")
	}
}

// podman prints bare image IDs, names without a slash and its own created
// format; a quadlet container carries its unit and auto-update labels.
func TestParsePodman(t *testing.T) {
	id := strings.Repeat("c", 64)
	img := strings.Repeat("d", 64)
	ctr := id + "\tlabrat\tghcr.io/mpreissner/labrat:0.1\t" + img + "\trunning\t<no value>\t<no value>\tfalse\tprivate\tbridge\tnull\t/var/lib/labrat \t<no value>\t<no value>\t<no value>\tlabrat.service\tregistry\t"
	cs, errs := ParseContainers([]string{"@@RUNTIME docker", "@@ERR docker is installed but its daemon is not reachable", "@@RUNTIME podman", ctr})
	if errs == "" || len(cs) != 1 {
		t.Fatalf("got %d containers, errs %q", len(cs), errs)
	}
	c := cs[0]
	if c.Runtime != RuntimePodman || c.ImageID != "sha256:"+img || c.Name != "labrat" || c.SystemdUnit != "labrat.service" || c.AutoUpdate != "registry" || c.Project != "" || c.ComposeMissing {
		t.Errorf("container %+v", c)
	}

	imgLine := img + "\t[\"ghcr.io/mpreissner/labrat:0.1\"]\t[]\tlinux/amd64\t2027-01-01 18:35:51.345774319 +0000 UTC\t{\"Labels\":{\"org.opencontainers.image.title\":\"labrat\"}}"
	ims := ParseImages([]string{"@@RUNTIME podman", imgLine})
	if len(ims) != 1 {
		t.Fatalf("images %+v", ims)
	}
	if im := ims[0]; im.ID != "sha256:"+img || im.Runtime != RuntimePodman || im.Title != "labrat" || im.Created != "2027-01-01T18:35:51.345774319Z" {
		t.Errorf("image %+v", im)
	}

	// 0.2 collector output: label keys, then the compose check.
	cur := id + "\t/ha\tghcr.io/home-assistant/x:1\tsha256:" + img + "\trunning\t\t\tfalse\t\thost\tnull\t\t\t\t\t\t\tfoo io.hass.type \t"
	cs, _ = ParseContainers([]string{cur})
	if len(cs) != 1 || cs[0].Owner != OwnerHass || cs[0].ComposeMissing {
		t.Errorf("0.2 format %+v", cs)
	}

	// 0.1.0 collector output (15 template fields + compose check) still parses.
	old := id + "\t/web\tnginx:1\tsha256:" + img + "\trunning\tsite\tweb\tfalse\t\tbridge\tnull\t\t/srv\t/srv/c.yml\t\t0"
	cs, _ = ParseContainers([]string{old})
	if len(cs) != 1 || !cs[0].ComposeMissing || cs[0].Runtime != RuntimeDocker || cs[0].SystemdUnit != "" {
		t.Errorf("old format %+v", cs)
	}
}

func TestSelfApplyScript(t *testing.T) {
	s, err := SelfApplyScript(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, "NEEDRESTART_SUSPEND=1") || strings.Contains(s, "NEEDRESTART_MODE=a") || !strings.Contains(s, "needrestart -b -r l") {
		t.Error("self apply script does not hold needrestart back")
	}
	if i, j := strings.Index(s, "needrestart -b"), strings.Index(s, `echo "labrat: apply finished"`); i < 0 || j < i {
		t.Error("restart list must come before the finish line")
	}
	out := "x\nlabrat: would restart cron.service\nlabrat: would restart ssh.service\nlabrat: apply finished\n"
	if got := WouldRestart(out); strings.Join(got, ",") != "cron.service,ssh.service" {
		t.Errorf("WouldRestart %v", got)
	}
}
