package containers

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/collect"
)

// ---- docker run adoption: turn a container started with docker run into
// a one-service compose project that recreates it exactly ----

// Adoption constants.
const (
	// DefaultAdoptDir is where adopted compose projects are written.
	DefaultAdoptDir = "/opt/compose"
	// AdoptEnvFile holds an adopted container's environment, mode 0600, so
	// compose.yaml carries no secrets.
	AdoptEnvFile = "container.env"
	// adoptCheckFile overrides the container name for the check container.
	adoptCheckFile = ".labrat-check.yaml"
	// CheckSuffix names the throwaway container that proves the compose
	// file reproduces the original before anything is stopped.
	CheckSuffix = "-labrat-check"
)

// Owners: orchestrators whose labels mark a container as theirs.
const (
	OwnerHass      = collect.OwnerHass
	OwnerSwarm     = collect.OwnerSwarm
	OwnerK8s       = collect.OwnerK8s
	OwnerPortainer = collect.OwnerPortainer
)

// OwnerFromLabels names the orchestrator a container's label keys point
// to, or "".
func OwnerFromLabels(keys []string) string { return collect.OwnerFromLabels(keys) }

// AdoptEligible decides whether a container can be converted to compose.
// project is its compose project label, owner OwnerFromLabels of its
// labels, self true for labrat's own container.
func AdoptEligible(runtime, project, owner string, self, optOut, excluded bool) Eligibility {
	switch {
	case self:
		return Eligibility{Reason: "this is labrat's own container"}
	case runtime != "" && runtime != "docker":
		return Eligibility{Reason: "only docker containers can be converted"}
	case project != "":
		return Eligibility{Reason: "already managed by compose"}
	case owner != "":
		return Eligibility{Reason: "managed by " + owner}
	case optOut:
		return Eligibility{Reason: "labeled " + UpdateLabel + "=false"}
	case excluded:
		return Eligibility{Reason: "excluded from updates in labrat"}
	}
	return Eligibility{OK: true}
}

// ProjectName derives a compose project (and service) name from a
// container name: lowercased, reduced to [a-z0-9_-].
func ProjectName(container string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(container) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	s := strings.TrimLeft(b.String(), "_-")
	if s == "" {
		return "container"
	}
	return s
}

// AdoptComposeOK reports whether a compose version ("2.30.1", "v5.8.1")
// supports what adoption writes: env_file with format raw needs 2.30.
func AdoptComposeOK(version string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if err1 != nil || err2 != nil {
		return false
	}
	return major > 2 || major == 2 && minor >= 30
}

// ---- the compose model ----

// Service is one compose service, in compose's own key names (the y tags).
// Empty fields are left out of the file; a non-nil pointer to an empty
// list is written as [] (an entrypoint cleared on purpose).
type Service struct {
	Image             string                `y:"image"`
	ContainerName     string                `y:"container_name"`
	Hostname          string                `y:"hostname"`
	Domainname        string                `y:"domainname"`
	User              string                `y:"user"`
	WorkingDir        string                `y:"working_dir"`
	Entrypoint        *[]string             `y:"entrypoint"`
	Command           *[]string             `y:"command"`
	EnvFile           []EnvFileRef          `y:"env_file"`
	Labels            map[string]string     `y:"labels"`
	Tty               bool                  `y:"tty"`
	StdinOpen         bool                  `y:"stdin_open"`
	Restart           string                `y:"restart"`
	StopSignal        string                `y:"stop_signal"`
	StopGracePeriod   string                `y:"stop_grace_period"`
	Healthcheck       *Healthcheck          `y:"healthcheck"`
	NetworkMode       string                `y:"network_mode"`
	Networks          map[string]*NetAttach `y:"networks"`
	Ports             []Port                `y:"ports"`
	Expose            []string              `y:"expose"`
	Volumes           []Mount               `y:"volumes"`
	VolumesFrom       []string              `y:"volumes_from"`
	Tmpfs             []string              `y:"tmpfs"`
	CapAdd            []string              `y:"cap_add"`
	CapDrop           []string              `y:"cap_drop"`
	Privileged        bool                  `y:"privileged"`
	SecurityOpt       []string              `y:"security_opt"`
	ReadOnly          bool                  `y:"read_only"`
	Init              bool                  `y:"init"`
	Devices           []string              `y:"devices"`
	DeviceCgroupRules []string              `y:"device_cgroup_rules"`
	DNS               []string              `y:"dns"`
	DNSSearch         []string              `y:"dns_search"`
	DNSOpt            []string              `y:"dns_opt"`
	ExtraHosts        []string              `y:"extra_hosts"`
	Pid               string                `y:"pid"`
	Ipc               string                `y:"ipc"`
	Uts               string                `y:"uts"`
	Userns            string                `y:"userns_mode"`
	Cgroup            string                `y:"cgroup"`
	CgroupParent      string                `y:"cgroup_parent"`
	GroupAdd          []string              `y:"group_add"`
	Sysctls           map[string]string     `y:"sysctls"`
	Ulimits           map[string]Ulimit     `y:"ulimits"`
	ShmSize           int64                 `y:"shm_size"`
	OomScoreAdj       int64                 `y:"oom_score_adj"`
	OomKillDisable    bool                  `y:"oom_kill_disable"`
	MemLimit          int64                 `y:"mem_limit"`
	MemReservation    int64                 `y:"mem_reservation"`
	MemSwapLimit      int64                 `y:"memswap_limit"`
	MemSwappiness     *int64                `y:"mem_swappiness"`
	Cpus              float64               `y:"cpus"`
	CPUShares         int64                 `y:"cpu_shares"`
	CPUQuota          int64                 `y:"cpu_quota"`
	CPUPeriod         int64                 `y:"cpu_period"`
	Cpuset            string                `y:"cpuset"`
	PidsLimit         int64                 `y:"pids_limit"`
	Logging           *Logging              `y:"logging"`
	Deploy            *Deploy               `y:"deploy"`
}

// EnvFileRef is one env_file entry.
type EnvFileRef struct {
	Path   string `y:"path"`
	Format string `y:"format"`
}

// Healthcheck is a service healthcheck; durations are Go durations.
type Healthcheck struct {
	Test          []string `y:"test"`
	Interval      string   `y:"interval"`
	Timeout       string   `y:"timeout"`
	StartPeriod   string   `y:"start_period"`
	StartInterval string   `y:"start_interval"`
	Retries       int64    `y:"retries"`
	Disable       bool     `y:"disable"`
}

// NetAttach is a service's attachment to one network.
type NetAttach struct {
	Aliases    []string          `y:"aliases"`
	IPv4       string            `y:"ipv4_address"`
	IPv6       string            `y:"ipv6_address"`
	GwPriority int64             `y:"gw_priority"`
	DriverOpts map[string]string `y:"driver_opts"`
}

// Port is a published port, in long syntax.
type Port struct {
	Target    int64  `y:"target"`
	Published string `y:"published"`
	HostIP    string `y:"host_ip"`
	Protocol  string `y:"protocol"`
}

// Mount is a bind or volume mount, in long syntax.
type Mount struct {
	Type     string     `y:"type"`
	Source   string     `y:"source"`
	Target   string     `y:"target"`
	ReadOnly bool       `y:"read_only"`
	Bind     *BindOpts  `y:"bind"`
	Volume   *VolumeOpt `y:"volume"`
}

// BindOpts are a bind mount's options.
type BindOpts struct {
	Propagation string `y:"propagation"`
	SELinux     string `y:"selinux"`
}

// VolumeOpt are a volume mount's options.
type VolumeOpt struct {
	NoCopy bool `y:"nocopy"`
}

// Ulimit is one ulimit.
type Ulimit struct {
	Soft int64 `y:"soft"`
	Hard int64 `y:"hard"`
}

// Logging is a service's log driver.
type Logging struct {
	Driver  string            `y:"driver"`
	Options map[string]string `y:"options"`
}

// Deploy carries GPU reservations, the only deploy keys adoption writes.
type Deploy struct {
	Resources *Resources `y:"resources"`
}

// Resources holds reservations.
type Resources struct {
	Reservations *Reservations `y:"reservations"`
}

// Reservations holds device requests.
type Reservations struct {
	Devices []DeviceRequest `y:"devices"`
}

// DeviceRequest is a GPU (or other device driver) request.
type DeviceRequest struct {
	Driver       string            `y:"driver"`
	Count        rawScalar         `y:"count"`
	DeviceIDs    []string          `y:"device_ids"`
	Capabilities []string          `y:"capabilities"`
	Options      map[string]string `y:"options"`
}

// rawScalar is written without quotes ("all", a number).
type rawScalar string

// Adoption is what labrat learned from a container's inspect output: the
// service that recreates it, its environment (secret: never logged,
// stored or shown), what it left out on purpose and what stops it.
type Adoption struct {
	ID       string
	Name     string
	Running  bool
	ImageID  string // the image the container runs
	Restart  string // the restart policy as docker update takes it
	Hash     string // config hash: refuses a job if the container changed since the preview
	Service  Service
	Env      map[string]string
	Networks []string // external networks
	Volumes  []string // external volumes
	Ignored  []string // non-default settings left out on purpose
	Blockers []string
}

// EnvKeys lists the environment variable names, sorted.
func (a *Adoption) EnvKeys() []string { return SortedKeys(a.Env) }

// ---- docker inspect input ----

type inspectCtr struct {
	ID              string `json:"Id"`
	Created         string
	Name            string
	Image           string
	AppArmorProfile string
	State           struct {
		Status  string
		Running bool
	}
	Config          json.RawMessage
	HostConfig      json.RawMessage
	NetworkSettings struct {
		Networks map[string]json.RawMessage
	}
	Mounts []struct {
		Type        string
		Name        string
		Source      string
		Destination string
		Mode        string
		RW          bool
		Propagation string
	}
}

type healthConfig struct {
	Test          []string
	Interval      int64
	Timeout       int64
	StartPeriod   int64
	StartInterval int64
	Retries       int64
}

type ctrConfig struct {
	Hostname     string
	Domainname   string
	User         string
	ExposedPorts map[string]struct{}
	Tty          bool
	OpenStdin    bool
	Env          []string
	Cmd          []string
	Entrypoint   []string
	Healthcheck  *healthConfig
	Image        string
	WorkingDir   string
	Labels       map[string]string
	StopSignal   string
	StopTimeout  *int64
}

type hostConfig struct {
	LogConfig struct {
		Type   string
		Config map[string]string
	}
	NetworkMode  string
	PortBindings map[string][]struct {
		HostIP   string `json:"HostIp"`
		HostPort string
	}
	RestartPolicy struct {
		Name              string
		MaximumRetryCount int
	}
	VolumesFrom       []string
	CapAdd            []string
	CapDrop           []string
	CgroupnsMode      string
	DNS               []string `json:"Dns"`
	DNSOptions        []string `json:"DnsOptions"`
	DNSSearch         []string `json:"DnsSearch"`
	ExtraHosts        []string
	GroupAdd          []string
	IpcMode           string
	OomScoreAdj       int64
	PidMode           string
	Privileged        bool
	ReadonlyRootfs    bool
	SecurityOpt       []string
	Tmpfs             map[string]string
	UTSMode           string
	UsernsMode        string
	ShmSize           int64
	Runtime           string
	Isolation         string
	CPUShares         int64  `json:"CpuShares"`
	Memory            int64  `json:"Memory"`
	NanoCpus          int64  `json:"NanoCpus"`
	CgroupParent      string `json:"CgroupParent"`
	CPUPeriod         int64  `json:"CpuPeriod"`
	CPUQuota          int64  `json:"CpuQuota"`
	CpusetCpus        string
	MemoryReservation int64
	MemorySwap        int64
	MemorySwappiness  *int64
	OomKillDisable    *bool
	PidsLimit         *int64
	Devices           []struct {
		PathOnHost        string
		PathInContainer   string
		CgroupPermissions string
	}
	DeviceCgroupRules []string
	DeviceRequests    []struct {
		Driver       string
		Count        int64
		DeviceIDs    []string
		Capabilities [][]string
		Options      map[string]string
	}
	Ulimits []struct {
		Name string
		Hard int64
		Soft int64
	}
	Sysctls    map[string]string
	Init       *bool
	Links      []string
	AutoRemove bool
	Mounts     []map[string]any
}

type endpoint struct {
	IPAMConfig *struct {
		IPv4Address  string
		IPv6Address  string
		LinkLocalIPs []string
	}
	Links      []string
	Aliases    []string
	DriverOpts map[string]string
	GwPriority int64
}

type imageInspect struct {
	ID     string `json:"Id"`
	Config struct {
		User         string
		ExposedPorts map[string]struct{}
		Env          []string
		Cmd          []string
		Entrypoint   []string
		Healthcheck  *healthConfig
		WorkingDir   string
		Labels       map[string]string
		StopSignal   string
	}
}

// Keys of docker inspect output adoption reproduces, and keys it leaves
// out on purpose. Any other key at a non-default value blocks adoption.
var (
	configMapped = set("Hostname", "Domainname", "User", "ExposedPorts", "Tty", "OpenStdin", "Env", "Cmd",
		"Entrypoint", "Healthcheck", "Image", "WorkingDir", "Labels", "StopSignal", "StopTimeout")
	configIgnored = set("Shell")
	hostMapped    = set("LogConfig", "NetworkMode", "PortBindings", "RestartPolicy", "VolumesFrom", "CapAdd",
		"CapDrop", "CgroupnsMode", "Dns", "DnsOptions", "DnsSearch", "ExtraHosts", "GroupAdd", "IpcMode",
		"OomScoreAdj", "PidMode", "Privileged", "ReadonlyRootfs", "SecurityOpt", "Tmpfs", "UTSMode", "UsernsMode",
		"ShmSize", "Runtime", "Isolation", "CpuShares", "Memory", "NanoCpus", "CgroupParent", "CpuPeriod",
		"CpuQuota", "CpusetCpus", "MemoryReservation", "MemorySwap", "MemorySwappiness", "OomKillDisable",
		"PidsLimit", "Devices", "DeviceCgroupRules", "DeviceRequests", "Ulimits", "Sysctls", "Init", "Links",
		"AutoRemove", "Mounts")
	hostIgnored = set("ContainerIDFile", "VolumeDriver", "KernelMemory", "KernelMemoryTCP")
	// silent: set on every container, or carried by another key (Binds and
	// Config.Volumes by the mount list).
	silent = set("Config.AttachStdin", "Config.AttachStdout", "Config.AttachStderr", "Config.StdinOnce",
		"Config.ArgsEscaped", "Config.Volumes", "HostConfig.ConsoleSize", "HostConfig.MaskedPaths",
		"HostConfig.ReadonlyPaths", "HostConfig.Binds")
	endpointMapped  = set("IPAMConfig", "Links", "Aliases", "DriverOpts", "GwPriority")
	endpointIgnored = set("NetworkID", "EndpointID", "Gateway", "IPAddress", "IPPrefixLen", "IPv6Gateway",
		"GlobalIPv6Address", "GlobalIPv6PrefixLen", "MacAddress", "DNSNames")
)

func set(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// isDefault reports whether a raw JSON value is empty: null, false, 0, "",
// [] or {}.
func isDefault(raw json.RawMessage) bool {
	switch s := string(bytes.TrimSpace(raw)); s {
	case "null", "false", "0", `""`, "[]", "{}":
		return true
	}
	return false
}

// walk sorts a raw object's keys into mapped, ignored and unknown. It
// returns the ignored keys set to something, and blockers for the unknown
// ones.
func walk(raw json.RawMessage, section string, mapped, ignored map[string]bool) (notes, blockers []string, err error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", section, err)
	}
	for _, k := range SortedKeys(m) {
		switch {
		case mapped[k], silent[section+"."+k]:
		case isDefault(m[k]):
		case ignored[k]:
			notes = append(notes, section+"."+k)
		default:
			blockers = append(blockers, "cannot reproduce "+section+"."+k)
		}
	}
	return notes, blockers, nil
}

var (
	imageIDLikeRe = regexp.MustCompile(`^(sha256:)?[0-9a-f]{12,64}$`)
	anonVolumeRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	composeKeyRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	envKeyBadRe   = regexp.MustCompile(`[\s=]|^#`)
	restartRe     = regexp.MustCompile(`^(no|always|unless-stopped|on-failure(:[0-9]+)?)$`)
	sha16Re       = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// ConfigHash fingerprints a container's identity and configuration.
func ConfigHash(id, created string, config, host json.RawMessage) string {
	h := sha256.New()
	for _, p := range [][]byte{[]byte(id), []byte(created), config, host} {
		h.Write(p)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// MapRun reads docker inspect output for a container (ctrJSON, one object
// or a one-element array) and its image (imgJSON), and builds the compose
// service that recreates it. logDriver is the daemon's default log driver.
// Settings it cannot reproduce become Blockers.
func MapRun(ctrJSON, imgJSON []byte, logDriver string) (*Adoption, error) {
	var ci inspectCtr
	if err := unmarshalOne(ctrJSON, &ci); err != nil {
		return nil, fmt.Errorf("container inspect: %w", err)
	}
	var img imageInspect
	if err := unmarshalOne(imgJSON, &img); err != nil {
		return nil, fmt.Errorf("image inspect: %w", err)
	}
	var cfg ctrConfig
	if err := json.Unmarshal(ci.Config, &cfg); err != nil {
		return nil, fmt.Errorf("container config: %w", err)
	}
	var hc hostConfig
	if err := json.Unmarshal(ci.HostConfig, &hc); err != nil {
		return nil, fmt.Errorf("container host config: %w", err)
	}
	a := &Adoption{
		ID: ci.ID, Name: strings.TrimPrefix(ci.Name, "/"), Running: ci.State.Running, ImageID: img.ID,
		Hash: ConfigHash(ci.ID, ci.Created, ci.Config, ci.HostConfig), Env: map[string]string{},
	}
	block := func(f string, args ...any) { a.Blockers = append(a.Blockers, fmt.Sprintf(f, args...)) }
	for _, w := range []struct {
		raw             json.RawMessage
		section         string
		mapped, ignored map[string]bool
	}{
		{ci.Config, "Config", configMapped, configIgnored},
		{ci.HostConfig, "HostConfig", hostMapped, hostIgnored},
	} {
		n, b, err := walk(w.raw, w.section, w.mapped, w.ignored)
		if err != nil {
			return nil, err
		}
		a.Ignored = append(a.Ignored, n...)
		a.Blockers = append(a.Blockers, b...)
	}
	if o := OwnerFromLabels(SortedKeys(cfg.Labels)); o != "" {
		block("managed by %s", o)
	}
	if cfg.Labels["com.docker.compose.project"] != "" && !strings.HasSuffix(a.Name, CheckSuffix) {
		block("already managed by compose")
	}
	if !containerNameRe.MatchString(a.Name) {
		block("container name %q cannot be used in a script", a.Name)
	}

	s := &a.Service
	s.ContainerName = a.Name
	switch {
	case imageIDLikeRe.MatchString(cfg.Image):
		block("started from an image ID, not a tag: recreate it from a tag first")
	case !imageRefRe.MatchString(cfg.Image):
		block("image reference %q cannot be used", cfg.Image)
	}
	s.Image = cfg.Image

	// Identity and process.
	mode := hc.NetworkMode
	sharedNet := mode == "host" || strings.HasPrefix(mode, "container:")
	if cfg.Hostname != "" && !sharedNet && (len(ci.ID) < 12 || cfg.Hostname != ci.ID[:12]) {
		s.Hostname = cfg.Hostname
	}
	s.Domainname = cfg.Domainname
	if cfg.User != img.Config.User {
		s.User = cfg.User
	}
	if cfg.WorkingDir != img.Config.WorkingDir {
		s.WorkingDir = cfg.WorkingDir
	}
	if !sameList(cfg.Entrypoint, img.Config.Entrypoint) {
		ep, cmd := nonNil(cfg.Entrypoint), nonNil(cfg.Cmd)
		s.Entrypoint, s.Command = &ep, &cmd
	} else if !sameList(cfg.Cmd, img.Config.Cmd) {
		cmd := nonNil(cfg.Cmd)
		s.Command = &cmd
	}
	imgEnv := map[string]string{}
	for _, e := range img.Config.Env {
		k, v, _ := strings.Cut(e, "=")
		imgEnv[k] = v
	}
	for _, e := range cfg.Env {
		k, v, ok := strings.Cut(e, "=")
		if iv, in := imgEnv[k]; in && iv == v && ok {
			continue
		}
		switch {
		case !ok:
			block("environment variable %s has no value", k)
		case envKeyBadRe.MatchString(k) || k == "":
			block("environment variable name %q cannot be written to an env file", k)
		case strings.ContainsAny(v, "\n\r\x00"):
			block("environment variable %s contains a line break", k)
		}
		a.Env[k] = v
	}
	if len(a.Env) > 0 {
		s.EnvFile = []EnvFileRef{{Path: AdoptEnvFile, Format: "raw"}}
	}
	for k, v := range cfg.Labels {
		if strings.HasPrefix(k, "com.docker.compose.") {
			continue
		}
		if iv, ok := img.Config.Labels[k]; ok && iv == v {
			continue
		}
		if s.Labels == nil {
			s.Labels = map[string]string{}
		}
		s.Labels[k] = v
	}
	s.Tty, s.StdinOpen = cfg.Tty, cfg.OpenStdin
	if cfg.StopSignal != img.Config.StopSignal {
		s.StopSignal = cfg.StopSignal
	}
	if cfg.StopTimeout != nil {
		s.StopGracePeriod = (time.Duration(*cfg.StopTimeout) * time.Second).String()
	}
	if !reflect.DeepEqual(cfg.Healthcheck, img.Config.Healthcheck) && cfg.Healthcheck != nil {
		s.Healthcheck = mapHealth(cfg.Healthcheck)
	}

	// Restart.
	switch p := hc.RestartPolicy; p.Name {
	case "", "no":
		a.Restart = "no"
	case "on-failure":
		s.Restart = "on-failure"
		if p.MaximumRetryCount > 0 {
			s.Restart = fmt.Sprintf("on-failure:%d", p.MaximumRetryCount)
		}
		a.Restart = s.Restart
	case "always", "unless-stopped":
		s.Restart, a.Restart = p.Name, p.Name
	default:
		block("unknown restart policy %q", p.Name)
	}

	// Networking.
	aliasSkip := set(a.Name, cfg.Labels["com.docker.compose.service"])
	if len(ci.ID) >= 12 {
		aliasSkip[ci.ID[:12]] = true
	}
	switch {
	case mode == "host" || mode == "none" || strings.HasPrefix(mode, "container:"):
		s.NetworkMode = mode
	case mode == "" || mode == "default" || mode == "bridge":
		s.NetworkMode = "bridge"
		if len(ci.NetworkSettings.Networks) > 1 {
			block("attached to the default bridge and other networks: compose cannot do both")
		}
	default:
		if _, ok := ci.NetworkSettings.Networks[mode]; !ok {
			block("network mode %q is not one of its networks", mode)
		}
	}
	for _, name := range SortedKeys(ci.NetworkSettings.Networks) {
		raw := ci.NetworkSettings.Networks[name]
		n, b, err := walk(raw, "Networks."+name, endpointMapped, endpointIgnored)
		if err != nil {
			return nil, err
		}
		a.Blockers = append(a.Blockers, b...)
		_ = n // endpoint addresses are assigned by docker, not chosen
		if s.NetworkMode != "" {
			continue
		}
		var ep endpoint
		if err := json.Unmarshal(raw, &ep); err != nil {
			return nil, fmt.Errorf("network %s: %w", name, err)
		}
		if !composeKeyRe.MatchString(name) {
			block("network name %q cannot be used in compose", name)
		}
		if len(ep.Links) > 0 {
			block("uses legacy links on network %s", name)
		}
		att := &NetAttach{DriverOpts: ep.DriverOpts, GwPriority: ep.GwPriority}
		if ep.IPAMConfig != nil {
			att.IPv4, att.IPv6 = ep.IPAMConfig.IPv4Address, ep.IPAMConfig.IPv6Address
			if len(ep.IPAMConfig.LinkLocalIPs) > 0 {
				block("link-local addresses on network %s", name)
			}
		}
		for _, al := range ep.Aliases {
			if !aliasSkip[al] && !contains(att.Aliases, al) {
				att.Aliases = append(att.Aliases, al)
			}
		}
		sort.Strings(att.Aliases)
		if s.Networks == nil {
			s.Networks = map[string]*NetAttach{}
		}
		s.Networks[name] = att
		a.Networks = append(a.Networks, name)
	}
	if len(hc.Links) > 0 {
		block("uses legacy --link")
	}
	bound := map[string]bool{}
	for _, key := range SortedKeys(hc.PortBindings) {
		bound[key] = true
		port, proto := splitPort(key)
		for _, pb := range hc.PortBindings[key] {
			s.Ports = append(s.Ports, Port{Target: port, Published: pb.HostPort, HostIP: pb.HostIP, Protocol: proto})
		}
	}
	sort.SliceStable(s.Ports, func(i, j int) bool {
		pi, pj := s.Ports[i], s.Ports[j]
		if pi.Target != pj.Target {
			return pi.Target < pj.Target
		}
		if pi.Protocol != pj.Protocol {
			return pi.Protocol < pj.Protocol
		}
		return pi.HostIP+"/"+pi.Published < pj.HostIP+"/"+pj.Published
	})
	for _, key := range SortedKeys(cfg.ExposedPorts) {
		if _, inImage := img.Config.ExposedPorts[key]; !inImage && !bound[key] {
			s.Expose = append(s.Expose, key)
		}
	}
	s.DNS, s.DNSSearch, s.DNSOpt = hc.DNS, hc.DNSSearch, hc.DNSOptions
	for _, h := range hc.ExtraHosts {
		name, ip, ok := strings.Cut(h, ":")
		if !ok {
			block("extra host %q is not host:address", h)
			continue
		}
		s.ExtraHosts = append(s.ExtraHosts, name+"="+ip)
	}

	// Storage.
	for _, m := range ci.Mounts {
		opts := map[string]bool{}
		for _, o := range strings.Split(m.Mode, ",") {
			if o != "" {
				opts[o] = true
			}
		}
		mt := Mount{Type: m.Type, Target: m.Destination, ReadOnly: !m.RW}
		for o := range opts {
			switch o {
			case "ro", "rw", "z", "Z", "nocopy", "consistent", "cached", "delegated",
				"private", "rprivate", "shared", "rshared", "slave", "rslave":
			default:
				block("mount option %q at %s", o, m.Destination)
			}
		}
		switch m.Type {
		case "bind":
			mt.Source = m.Source
			b := &BindOpts{}
			if m.Propagation != "" && m.Propagation != "rprivate" {
				b.Propagation = m.Propagation
			}
			if opts["z"] {
				b.SELinux = "z"
			} else if opts["Z"] {
				b.SELinux = "Z"
			}
			if *b != (BindOpts{}) {
				mt.Bind = b
			}
		case "volume":
			mt.Source = m.Name
			if !composeKeyRe.MatchString(m.Name) {
				block("volume name %q cannot be used in compose", m.Name)
			}
			if opts["nocopy"] {
				mt.Volume = &VolumeOpt{NoCopy: true}
			}
			if !contains(a.Volumes, m.Name) {
				a.Volumes = append(a.Volumes, m.Name)
			}
			if anonVolumeRe.MatchString(m.Name) {
				a.Ignored = append(a.Ignored, "anonymous volume at "+m.Destination+" kept as external volume "+m.Name[:12])
			}
		default:
			block("cannot reproduce a %s mount at %s", m.Type, m.Destination)
			continue
		}
		s.Volumes = append(s.Volumes, mt)
	}
	sort.SliceStable(s.Volumes, func(i, j int) bool { return s.Volumes[i].Target < s.Volumes[j].Target })
	sort.Strings(a.Volumes)
	for _, hm := range hc.Mounts {
		a.Blockers = append(a.Blockers, mountBlockers(hm)...)
	}
	for _, v := range hc.VolumesFrom {
		s.VolumesFrom = append(s.VolumesFrom, "container:"+v)
	}
	for _, p := range SortedKeys(hc.Tmpfs) {
		if o := hc.Tmpfs[p]; o != "" {
			s.Tmpfs = append(s.Tmpfs, p+":"+o)
		} else {
			s.Tmpfs = append(s.Tmpfs, p)
		}
	}

	// Security.
	s.CapAdd, s.CapDrop = normCaps(hc.CapAdd), normCaps(hc.CapDrop)
	s.Privileged, s.SecurityOpt, s.ReadOnly = hc.Privileged, hc.SecurityOpt, hc.ReadonlyRootfs
	s.Init = hc.Init != nil && *hc.Init
	switch p := ci.AppArmorProfile; {
	case p == "" || p == "docker-default":
	case p == "unconfined" && hc.Privileged:
	case contains(hc.SecurityOpt, "apparmor="+p) || contains(hc.SecurityOpt, "apparmor:"+p):
	default:
		block("AppArmor profile %q is not set through security options", p)
	}
	if hc.Runtime != "" && hc.Runtime != "runc" {
		block("runs under the %s runtime", hc.Runtime)
	}
	if hc.Isolation != "" && hc.Isolation != "default" {
		block("isolation %q", hc.Isolation)
	}
	if hc.AutoRemove {
		block("started with --rm: it removes itself when it stops")
	}
	for _, d := range hc.Devices {
		dev := d.PathOnHost + ":" + d.PathInContainer
		if d.CgroupPermissions != "" && d.CgroupPermissions != "rwm" {
			dev += ":" + d.CgroupPermissions
		}
		s.Devices = append(s.Devices, dev)
	}
	s.DeviceCgroupRules = hc.DeviceCgroupRules
	for _, dr := range hc.DeviceRequests {
		req := DeviceRequest{Driver: dr.Driver, DeviceIDs: dr.DeviceIDs, Options: dr.Options}
		switch {
		case dr.Count < 0:
			req.Count = "all"
		case dr.Count > 0:
			req.Count = rawScalar(strconv.FormatInt(dr.Count, 10))
		}
		switch len(dr.Capabilities) {
		case 0:
		case 1:
			req.Capabilities = dr.Capabilities[0]
		default:
			block("device request with alternative capability sets")
		}
		if s.Deploy == nil {
			s.Deploy = &Deploy{Resources: &Resources{Reservations: &Reservations{}}}
		}
		s.Deploy.Resources.Reservations.Devices = append(s.Deploy.Resources.Reservations.Devices, req)
	}

	// Namespaces.
	s.Pid, s.Userns, s.CgroupParent, s.GroupAdd = hc.PidMode, hc.UsernsMode, hc.CgroupParent, hc.GroupAdd
	if hc.IpcMode != "" && hc.IpcMode != "private" && hc.IpcMode != "shareable" {
		s.Ipc = hc.IpcMode
	}
	if hc.UTSMode == "host" {
		s.Uts = "host"
	} else if hc.UTSMode != "" {
		block("UTS mode %q", hc.UTSMode)
	}
	if hc.CgroupnsMode == "host" {
		s.Cgroup = "host"
	}

	// Resources.
	s.Sysctls = hc.Sysctls
	for _, u := range hc.Ulimits {
		if s.Ulimits == nil {
			s.Ulimits = map[string]Ulimit{}
		}
		s.Ulimits[u.Name] = Ulimit{Soft: u.Soft, Hard: u.Hard}
	}
	if hc.ShmSize != 64<<20 {
		s.ShmSize = hc.ShmSize
	}
	s.OomScoreAdj = hc.OomScoreAdj
	s.OomKillDisable = hc.OomKillDisable != nil && *hc.OomKillDisable
	s.MemLimit, s.MemReservation = hc.Memory, hc.MemoryReservation
	if hc.MemorySwap != 0 && hc.MemorySwap != 2*hc.Memory {
		s.MemSwapLimit = hc.MemorySwap
	}
	if hc.MemorySwappiness != nil && *hc.MemorySwappiness >= 0 {
		s.MemSwappiness = hc.MemorySwappiness
	}
	s.Cpus = float64(hc.NanoCpus) / 1e9
	s.CPUShares, s.CPUQuota, s.CPUPeriod, s.Cpuset = hc.CPUShares, hc.CPUQuota, hc.CPUPeriod, hc.CpusetCpus
	if hc.PidsLimit != nil && *hc.PidsLimit > 0 {
		s.PidsLimit = *hc.PidsLimit
	}

	// Logging: only when it differs from the daemon's default.
	if hc.LogConfig.Type != "" && (hc.LogConfig.Type != logDriver || len(hc.LogConfig.Config) > 0) {
		s.Logging = &Logging{Driver: hc.LogConfig.Type, Options: hc.LogConfig.Config}
	}
	if !restartRe.MatchString(a.Restart) {
		block("restart policy %q", a.Restart)
	}
	return a, nil
}

func unmarshalOne(b []byte, v any) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(b, &arr); err != nil {
			return err
		}
		if len(arr) != 1 {
			return fmt.Errorf("want one object, got %d", len(arr))
		}
		b = arr[0]
	}
	return json.Unmarshal(b, v)
}

func mapHealth(h *healthConfig) *Healthcheck {
	if len(h.Test) == 1 && h.Test[0] == "NONE" {
		return &Healthcheck{Disable: true}
	}
	d := func(ns int64) string {
		if ns == 0 {
			return ""
		}
		return time.Duration(ns).String()
	}
	return &Healthcheck{Test: h.Test, Interval: d(h.Interval), Timeout: d(h.Timeout), StartPeriod: d(h.StartPeriod),
		StartInterval: d(h.StartInterval), Retries: h.Retries}
}

// mountBlockers checks a HostConfig.Mounts entry (from --mount) for
// options the long volume syntax adoption writes cannot carry.
func mountBlockers(m map[string]any) []string {
	target, _ := m["Target"].(string)
	var out []string
	for k, v := range m {
		switch k {
		case "Type", "Source", "Target", "ReadOnly", "Consistency":
		case "BindOptions":
			if o, ok := v.(map[string]any); ok {
				for bk, bv := range o {
					if bk != "Propagation" && bk != "CreateMountpoint" && !emptyAny(bv) {
						out = append(out, "cannot reproduce bind option "+bk+" at "+target)
					}
				}
			}
		case "VolumeOptions":
			if o, ok := v.(map[string]any); ok {
				for vk, vv := range o {
					if vk != "NoCopy" && vk != "Labels" && vk != "DriverConfig" && !emptyAny(vv) {
						out = append(out, "cannot reproduce volume option "+vk+" at "+target)
					}
				}
			}
		default:
			if !emptyAny(v) {
				out = append(out, "cannot reproduce mount option "+k+" at "+target)
			}
		}
	}
	sort.Strings(out)
	return out
}

func emptyAny(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case bool:
		return !t
	case float64:
		return t == 0
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		for _, x := range t {
			if !emptyAny(x) {
				return false
			}
		}
		return true
	}
	return false
}

func splitPort(key string) (int64, string) {
	p, proto, ok := strings.Cut(key, "/")
	if !ok {
		proto = "tcp"
	}
	n, _ := strconv.ParseInt(p, 10, 64)
	return n, proto
}

func normCaps(caps []string) []string {
	var out []string
	for _, c := range caps {
		c = strings.ToUpper(c)
		if c != "ALL" && !strings.HasPrefix(c, "CAP_") {
			c = "CAP_" + c
		}
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func sameList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- comparing ----

// Diff names the compose keys whose values differ between two services,
// container_name aside (the check container has its own).
func Diff(a, b *Service) []string {
	var out []string
	va, vb := reflect.ValueOf(*a), reflect.ValueOf(*b)
	t := va.Type()
	for i := 0; i < t.NumField(); i++ {
		key := t.Field(i).Tag.Get("y")
		if key == "container_name" {
			continue
		}
		if !reflect.DeepEqual(toNode(va.Field(i)), toNode(vb.Field(i))) {
			out = append(out, key)
		}
	}
	return out
}

// DiffEnv names the environment variables that differ; values stay out.
func DiffEnv(a, b map[string]string) []string {
	var out []string
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			out = append(out, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// ---- writing compose.yaml ----

type ykv struct {
	k string
	v any
}
type ymap []ykv
type ylist []any
type yraw string

// toNode turns a model value into a YAML node: nil for an empty value,
// which is left out.
func toNode(v reflect.Value) any {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		if v.Elem().Kind() == reflect.Slice {
			l := ylist{}
			for i := 0; i < v.Elem().Len(); i++ {
				l = append(l, toNode(v.Elem().Index(i)))
			}
			return l
		}
		n := toNode(v.Elem())
		if n == nil {
			return ymap{}
		}
		return n
	case reflect.Struct:
		var m ymap
		for i := 0; i < v.NumField(); i++ {
			if n := toNode(v.Field(i)); n != nil {
				m = append(m, ykv{v.Type().Field(i).Tag.Get("y"), n})
			}
		}
		if len(m) == 0 {
			return nil
		}
		return m
	case reflect.Map:
		if v.Len() == 0 {
			return nil
		}
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		m := ymap{}
		for _, k := range keys {
			n := toNode(v.MapIndex(k))
			if n == nil {
				if v.MapIndex(k).Kind() == reflect.String {
					n = ""
				} else {
					n = ymap{}
				}
			}
			m = append(m, ykv{k.String(), n})
		}
		return m
	case reflect.Slice:
		if v.Len() == 0 {
			return nil
		}
		l := ylist{}
		for i := 0; i < v.Len(); i++ {
			l = append(l, toNode(v.Index(i)))
		}
		return l
	case reflect.String:
		if v.Len() == 0 {
			return nil
		}
		if v.Type() == reflect.TypeOf(rawScalar("")) {
			return yraw(v.String())
		}
		return v.String()
	case reflect.Bool:
		if !v.Bool() {
			return nil
		}
		return yraw("true")
	case reflect.Int, reflect.Int64:
		if v.Int() == 0 {
			return nil
		}
		return yraw(strconv.FormatInt(v.Int(), 10))
	case reflect.Float64:
		if v.Float() == 0 {
			return nil
		}
		return yraw(strconv.FormatFloat(v.Float(), 'f', -1, 64))
	}
	panic("adopt: unsupported kind " + v.Kind().String())
}

var plainKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// yamlString quotes a string as a YAML double-quoted scalar; "$" is
// doubled so compose does not interpolate it.
func yamlString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(strings.ReplaceAll(s, "$", "$$"))
	return strings.TrimRight(b.String(), "\n")
}

func adoptKey(k string) string {
	switch strings.ToLower(k) {
	case "y", "n", "yes", "no", "on", "off", "true", "false", "null", "~":
		return yamlString(k)
	}
	if plainKeyRe.MatchString(k) && !strings.Contains(k, "$") {
		return k
	}
	return yamlString(k)
}

func scalar(n any) string {
	switch t := n.(type) {
	case yraw:
		return string(t)
	case string:
		return yamlString(t)
	}
	panic("adopt: not a scalar")
}

func writeNode(b *strings.Builder, n any, ind int) {
	pad := strings.Repeat(" ", ind)
	switch t := n.(type) {
	case ymap:
		for _, kv := range t {
			b.WriteString(pad)
			writeKV(b, kv, ind)
		}
	case ylist:
		for _, it := range t {
			b.WriteString(pad + "-")
			switch c := it.(type) {
			case ymap:
				if len(c) == 0 {
					b.WriteString(" {}\n")
					continue
				}
				for i, kv := range c {
					if i == 0 {
						b.WriteString(" ")
					} else {
						b.WriteString(pad + "  ")
					}
					writeKV(b, kv, ind+2)
				}
			case ylist:
				if len(c) == 0 {
					b.WriteString(" []\n")
					continue
				}
				b.WriteString("\n")
				writeNode(b, c, ind+2)
			default:
				b.WriteString(" " + scalar(c) + "\n")
			}
		}
	}
}

// writeKV writes "key: value" from the current column; nested values are
// indented from ind.
func writeKV(b *strings.Builder, kv ykv, ind int) {
	b.WriteString(adoptKey(kv.k) + ":")
	switch c := kv.v.(type) {
	case ymap:
		if len(c) == 0 {
			b.WriteString(" {}\n")
			return
		}
		b.WriteString("\n")
		writeNode(b, c, ind+2)
	case ylist:
		if len(c) == 0 {
			b.WriteString(" []\n")
			return
		}
		b.WriteString("\n")
		writeNode(b, c, ind+2)
	default:
		b.WriteString(" " + scalar(c) + "\n")
	}
}

// ComposeFile renders the compose project for an adoption: one service
// named after the project, with its networks and volumes external.
func ComposeFile(project string, a *Adoption, when time.Time) []byte {
	top := ymap{{"name", project}}
	top = append(top, ykv{"services", ymap{{project, toNode(reflect.ValueOf(a.Service))}}})
	if len(a.Networks) > 0 {
		nets := ymap{}
		for _, n := range a.Networks {
			nets = append(nets, ykv{n, ymap{{"external", yraw("true")}, {"name", n}}})
		}
		top = append(top, ykv{"networks", nets})
	}
	if len(a.Volumes) > 0 {
		vols := ymap{}
		for _, v := range a.Volumes {
			vols = append(vols, ykv{v, ymap{{"external", yraw("true")}, {"name", v}}})
		}
		top = append(top, ykv{"volumes", vols})
	}
	var b strings.Builder
	b.WriteString("# Written by labrat on " + when.UTC().Format("2006-01-02") + " to bring the docker run\n")
	b.WriteString("# container " + a.Name + " under compose. It recreates the container as it was.\n")
	if len(a.Env) > 0 {
		b.WriteString("# Environment values are in " + AdoptEnvFile + " (mode 0600).\n")
	}
	writeNode(&b, top, 0)
	return []byte(b.String())
}

// EnvFileContent renders the raw-format env file: one KEY=value a line.
func EnvFileContent(env map[string]string) []byte {
	var b strings.Builder
	for _, k := range SortedKeys(env) {
		b.WriteString(k + "=" + env[k] + "\n")
	}
	return []byte(b.String())
}

// checkOverride renames the service's container for the check.
func checkOverride(project, name string) []byte {
	var b strings.Builder
	writeNode(&b, ymap{{"services", ymap{{project, ymap{{"container_name", name + CheckSuffix}}}}}}, 0)
	return []byte(b.String())
}

// ---- scripts ----

// AdoptTarget is what the adoption scripts splice in; every field is
// validated.
type AdoptTarget struct {
	ID      string
	Name    string
	Project string
	Dir     string // the project directory: <adopt dir>/<project>
	JobID   int64
	Restart string // restart policy to restore on rollback
	Running bool
}

func (t AdoptTarget) validate() error {
	switch {
	case !containerIDRe.MatchString(t.ID):
		return fmt.Errorf("invalid container id %q", t.ID)
	case !containerNameRe.MatchString(t.Name):
		return fmt.Errorf("invalid container name %q", t.Name)
	case !composeNameRe.MatchString(t.Project) || strings.ContainsAny(t.Project, "."):
		return fmt.Errorf("invalid project name %q", t.Project)
	case !validPath(t.Dir) || path.Clean(t.Dir) != t.Dir || path.Base(t.Dir) != t.Project || path.Dir(t.Dir) == "/":
		return fmt.Errorf("invalid project directory %q", t.Dir)
	case t.Restart != "" && !restartRe.MatchString(t.Restart):
		return fmt.Errorf("invalid restart policy %q", t.Restart)
	}
	return nil
}

// AdoptDir joins the adopted-compose directory setting and a project.
func AdoptDir(base, project string) (string, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = DefaultAdoptDir
	}
	if !validPath(base) || path.Clean(base) != base {
		return "", fmt.Errorf("adopted compose directory %q is not a plain absolute path", base)
	}
	return path.Join(base, project), nil
}

const dcDetect = "if docker compose version >/dev/null 2>&1; then dc='docker compose'\n" +
	"elif command -v docker-compose >/dev/null 2>&1; then dc=docker-compose\n" +
	"else dc=''; fi\n"

func (t AdoptTarget) compose() string {
	return `$dc -p '` + t.Project + `' --project-directory '` + t.Dir + `' -f '` + t.Dir + `/compose.yaml'`
}

// AdoptFetchScript prints what adoption needs to know about a container,
// in marked sections: its inspect output, its image's, the image its
// reference resolves to now, the daemon's log driver, the compose version
// and whether the project directory is free. Its output holds the
// container's environment: never log it.
func AdoptFetchScript(id, dir string) (string, error) {
	if !containerIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid container id %q", id)
	}
	if !validPath(dir) {
		return "", fmt.Errorf("invalid directory %q", dir)
	}
	var b strings.Builder
	b.WriteString("set -u\n" + dcDetect)
	b.WriteString("id='" + id + "'\n")
	b.WriteString("echo '@@CONTAINER'\ndocker inspect --type container \"$id\" || exit 40\n")
	b.WriteString("echo '@@IMAGE'\ndocker image inspect \"$(docker inspect --format '{{.Image}}' \"$id\")\" || exit 41\n")
	b.WriteString("echo '@@REFID'\ndocker image inspect --format '{{.Id}}' \"$(docker inspect --format '{{.Config.Image}}' \"$id\")\" 2>/dev/null || echo missing\n")
	b.WriteString("echo '@@LOGDRIVER'\ndocker info --format '{{.LoggingDriver}}' 2>/dev/null\n")
	b.WriteString("echo '@@COMPOSE'\nif [ -n \"$dc\" ]; then $dc version --short 2>/dev/null || echo missing; else echo missing; fi\n")
	b.WriteString("echo '@@DIR'\nif [ ! -e '" + dir + "' ]; then echo absent; elif [ -d '" + dir + "' ] && [ -z \"$(ls -A '" + dir +
		"')\" ]; then echo empty; else echo taken; fi\n")
	return b.String(), nil
}

// AdoptFacts is AdoptFetchScript's output.
type AdoptFacts struct {
	Container, Image []byte
	RefID            string // image ID the reference resolves to now, or "missing"
	LogDriver        string
	Compose          string // compose version, or "missing"
	Dir              string // absent, empty or taken
}

// sections splits marked output ("@@NAME" lines) into its sections.
func sections(out string) map[string]string {
	m := map[string]string{}
	cur := ""
	var b strings.Builder
	flush := func() {
		if cur != "" {
			m[cur] = b.String()
		}
		b.Reset()
	}
	for _, l := range strings.SplitAfter(out, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "@@") && !strings.Contains(t, " ") && len(t) > 2 {
			flush()
			cur = t[2:]
			continue
		}
		b.WriteString(l)
	}
	flush()
	return m
}

// ParseAdoptFacts reads AdoptFetchScript's output.
func ParseAdoptFacts(out string) (AdoptFacts, error) {
	s := sections(out)
	f := AdoptFacts{
		Container: []byte(s["CONTAINER"]), Image: []byte(s["IMAGE"]),
		RefID: strings.TrimSpace(s["REFID"]), LogDriver: strings.TrimSpace(s["LOGDRIVER"]),
		Compose: strings.TrimSpace(s["COMPOSE"]), Dir: strings.TrimSpace(s["DIR"]),
	}
	if len(bytes.TrimSpace(f.Container)) == 0 || len(bytes.TrimSpace(f.Image)) == 0 {
		return f, errors.New("the container or its image could not be inspected")
	}
	return f, nil
}

// Check returns why the facts rule out adopting now, or nil.
func (f AdoptFacts) Check(imageID string) error {
	switch {
	case f.Compose == "" || f.Compose == "missing":
		return errors.New("docker compose is not installed on the host")
	case !AdoptComposeOK(f.Compose):
		return fmt.Errorf("docker compose %s is too old: 2.30 or later is needed", f.Compose)
	case f.Dir == "taken":
		return errors.New("the project directory already exists and is not empty")
	case f.Dir != "absent" && f.Dir != "empty":
		return errors.New("could not check the project directory")
	case f.RefID != imageID:
		return errors.New("the container's image tag now points to a different image: update or recreate the container first, then convert it")
	}
	return nil
}

// AdoptCheckScript writes the project (compose.yaml, and container.env
// mode 0600 when env is non-empty), validates it, creates a check
// container from it under a throwaway project without starting it, prints
// the check container's inspect output after "@@CHECK" and removes it. It
// stops nothing. Exits: 50 cannot write, 51 compose rejects the file, 52
// the check container cannot be created. Its output holds the
// environment: never log it.
func AdoptCheckScript(t AdoptTarget, composeYAML, env []byte) (string, error) {
	if err := t.validate(); err != nil {
		return "", err
	}
	d := t.Dir
	var b strings.Builder
	b.WriteString("set -u\n" + dcDetect)
	b.WriteString("[ -n \"$dc\" ] || { echo 'labrat: docker compose is not installed' >&2; exit 20; }\n")
	b.WriteString("mkdir -p '" + d + "' || exit 50\n")
	b.WriteString(writeFile(d+"/compose.yaml", composeYAML, "644", 50))
	if len(env) > 0 {
		b.WriteString("( umask 077; " + strings.TrimSuffix(writeFile(d+"/"+AdoptEnvFile, env, "600", 50), "\n") + " ) || exit 50\n")
	}
	b.WriteString(writeFile(d+"/"+adoptCheckFile, checkOverride(t.Project, t.Name), "644", 50))
	b.WriteString(t.compose() + " config -q >&2 || exit 51\n")
	chk := t.Name + CheckSuffix
	b.WriteString("docker rm -f '" + chk + "' >/dev/null 2>&1\n")
	b.WriteString("$dc -p '" + t.Project + "-labrat-check' --project-directory '" + d + "' -f '" + d + "/compose.yaml' -f '" + d + "/" + adoptCheckFile +
		"' create --pull never >&2 || { rm -f '" + d + "/" + adoptCheckFile + "'; exit 52; }\n")
	b.WriteString("echo '@@CHECK'\ndocker inspect --type container '" + chk + "'\nrc=$?\n")
	b.WriteString("docker rm -f '" + chk + "' >/dev/null 2>&1\nrm -f '" + d + "/" + adoptCheckFile + "'\n")
	b.WriteString("exit $rc\n")
	return b.String(), nil
}

func writeFile(p string, content []byte, mode string, code int) string {
	tmp := p + ".labrat-new"
	return fmt.Sprintf("printf '%%s' '%s' | base64 -d > '%s' && chmod %s '%s' && mv -f '%s' '%s' || { rm -f '%s'; exit %d; }\n",
		base64.StdEncoding.EncodeToString(content), tmp, mode, tmp, tmp, p, tmp, code)
}

// ParseAdoptCheck returns the check container's inspect output.
func ParseAdoptCheck(out string) []byte {
	return []byte(sections(out)["CHECK"])
}

// AdoptDiscardScript removes what AdoptCheckScript wrote (only those
// files, and the directory when it is then empty).
func AdoptDiscardScript(t AdoptTarget) (string, error) {
	if err := t.validate(); err != nil {
		return "", err
	}
	d := t.Dir
	return "docker rm -f '" + t.Name + CheckSuffix + "' >/dev/null 2>&1\n" +
		"rm -f '" + d + "/compose.yaml' '" + d + "/" + AdoptEnvFile + "' '" + d + "/" + adoptCheckFile + "'\n" +
		"rmdir '" + d + "' 2>/dev/null\nexit 0\n", nil
}

// ParkedName is the name the original container is parked under.
func (t AdoptTarget) ParkedName() string { return fmt.Sprintf("%s-labrat-%d", t.Name, t.JobID) }

// AdoptSwapScript parks the original (restart policy off, stopped,
// renamed) and brings the compose service up, or only creates it when the
// original was not running. Exits: 60-62 parking failed, 63 compose
// failed. A failure after parking needs AdoptRollbackScript.
func AdoptSwapScript(t AdoptTarget) (string, error) {
	if err := t.validate(); err != nil {
		return "", err
	}
	if t.JobID <= 0 {
		return "", errors.New("no job id")
	}
	var b strings.Builder
	b.WriteString("set -u\n" + dcDetect)
	b.WriteString("[ -n \"$dc\" ] || { echo 'labrat: docker compose is not installed' >&2; exit 20; }\n")
	b.WriteString("id='" + t.ID + "'\n")
	b.WriteString("echo 'labrat: stopping " + t.Name + "'\n")
	b.WriteString("docker update --restart=no \"$id\" >/dev/null || exit 60\n")
	b.WriteString("docker stop \"$id\" >/dev/null || exit 61\n")
	b.WriteString("docker rename \"$id\" '" + t.ParkedName() + "' || exit 62\n")
	if t.Running {
		b.WriteString("echo 'labrat: starting " + t.Name + " under compose'\n")
		b.WriteString(t.compose() + " up -d --pull never 2>&1 || exit 63\n")
	} else {
		b.WriteString("echo 'labrat: creating " + t.Name + " under compose (the original was not running)'\n")
		b.WriteString(t.compose() + " create --pull never 2>&1 || exit 63\n")
	}
	return b.String(), nil
}

// AdoptRollbackScript undoes a swap: removes the compose container, gives
// the original back its name and restart policy, starts it if it was
// running and moves the project directory aside to <dir>.failed-<job>.
func AdoptRollbackScript(t AdoptTarget) (string, error) {
	if err := t.validate(); err != nil {
		return "", err
	}
	restart := t.Restart
	if restart == "" {
		restart = "no"
	}
	var b strings.Builder
	b.WriteString("set -u\n" + dcDetect)
	b.WriteString("id='" + t.ID + "'\n")
	b.WriteString("[ -n \"$dc\" ] && " + t.compose() + " down 2>&1\n")
	b.WriteString("for c in $(docker ps -aq --filter 'name=^/" + t.Name + "$' --filter 'label=com.docker.compose.project=" + t.Project + "'); do docker rm -f \"$c\" >/dev/null; done\n")
	b.WriteString("[ \"$(docker inspect --format '{{.Name}}' \"$id\")\" = '/" + t.Name + "' ] || docker rename \"$id\" '" + t.Name + "' || exit 70\n")
	b.WriteString("docker update --restart='" + restart + "' \"$id\" >/dev/null || exit 71\n")
	if t.Running {
		b.WriteString("docker start \"$id\" >/dev/null || exit 72\n")
	}
	b.WriteString(fmt.Sprintf("[ -d '%s' ] && mv '%s' '%s.failed-%d'\n", t.Dir, t.Dir, t.Dir, t.JobID))
	b.WriteString("echo 'labrat: " + t.Name + " restored'\nexit 0\n")
	return b.String(), nil
}

// AdoptFinishScript removes the parked original. Volumes stay: the
// compose container uses them.
func AdoptFinishScript(t AdoptTarget) (string, error) {
	if err := t.validate(); err != nil {
		return "", err
	}
	return "docker rm '" + t.ID + "' >/dev/null || exit 80\necho 'labrat: removed the parked original " + t.ParkedName() + "'\n", nil
}

// InspectScript prints a named container's inspect output. It holds the
// environment: never log it.
func InspectScript(name string) (string, error) {
	if !containerNameRe.MatchString(name) {
		return "", fmt.Errorf("invalid container name %q", name)
	}
	return "docker inspect --type container '" + name + "'\n", nil
}

// ValidHash reports whether s looks like a ConfigHash.
func ValidHash(s string) bool { return sha16Re.MatchString(s) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
