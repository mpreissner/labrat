package containers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Version bumps move a container to a newer tag by editing the one token
// that sets it, in the compose file or in the project's .env, and then
// recreating the services from the new image.

// Bump groups.
const (
	BumpPatch = "patch"
	BumpNext  = "next"
)

// Tag sources: where a compose service's tag is set.
const (
	SourceLiteral = "literal" // in the compose file's image: line
	SourceEnv     = "env"     // a variable .env sets
	SourceDefault = "default" // a variable's compose default; a line is appended to .env
	SourceManual  = "manual"  // somewhere labrat cannot edit
)

// ManualSource is the reason shown for a tag labrat cannot edit.
const ManualSource = "Manual: the tag is set outside files labrat can edit."

// MaxReadFile is the largest compose or .env file labrat reads; MaxEditFile
// the largest it rewrites.
const (
	MaxReadFile = 256 << 10
	MaxEditFile = 64 << 10
)

// TagSource is where a service's tag is set.
type TagSource struct {
	Kind string
	File string // the file to edit (the .env for env and default)
	Var  string // the variable, for env and default
	Line int    // 1-based line of the token, for literal and env
	Col  int    // byte offset of the token in that line
	Note string // why the source is manual
}

// Key identifies the token: services whose tags come from the same token
// move together.
func (s TagSource) Key() string {
	switch s.Kind {
	case SourceLiteral:
		return fmt.Sprintf("%s:%d", s.File, s.Line)
	case SourceEnv, SourceDefault:
		return s.File + "#" + s.Var
	}
	return ""
}

func manual(note string) TagSource { return TagSource{Kind: SourceManual, Note: note} }

// FileContent is a file read from the guest.
type FileContent struct {
	Exists bool
	TooBig bool
	Data   []byte
}

// EnvFile is the .env compose reads for a project directory.
func EnvFile(dir string) string { return path.Join(dir, ".env") }

var (
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	varNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	tagRe     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	// ${VAR}, ${VAR:-default}, ${VAR-default} or $VAR.
	tagVarRe = regexp.MustCompile(`^(?:\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?-)([^${}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*))$`)
)

// DetectTagSource finds where a compose service's tag is set. files are
// the project's compose files in order (the last one that sets the
// service's image wins) and contents holds what was read of them and of
// the project's .env. current is the tag the container runs.
func DetectTagSource(files []string, dir, service, current string, contents map[string]FileContent) TagSource {
	var file, value string
	var line, valCol int
	for _, f := range files {
		fc := contents[f]
		if fc.TooBig {
			return manual(ManualSource + " (" + f + " is too large to read)")
		}
		if !fc.Exists {
			return manual(ManualSource + " (" + f + " could not be read)")
		}
		if l, v, col, ok := findImageLine(fc.Data, service); ok {
			file, line, value, valCol = f, l, v, col
		}
	}
	if file == "" {
		return manual(ManualSource + " (no image: line for service " + service + ")")
	}
	tag, tagCol, ok := splitImageTag(value)
	if !ok {
		return manual(ManualSource + " (the image: line for " + service + " has no tag labrat can read)")
	}
	if !strings.Contains(tag, "$") {
		if tag != current {
			return manual(ManualSource + " (" + file + " says " + tag + " but the container runs " + current + ")")
		}
		return TagSource{Kind: SourceLiteral, File: file, Line: line, Col: valCol + tagCol}
	}
	m := tagVarRe.FindStringSubmatch(tag)
	if m == nil {
		return manual(ManualSource + " (the tag is computed: " + tag + ")")
	}
	name, op, def := m[1], m[2], m[3]
	if name == "" {
		name = m[4]
	}
	env := EnvFile(dir)
	ec := contents[env]
	if ec.TooBig {
		return manual(ManualSource + " (" + env + " is too large to read)")
	}
	if ec.Exists {
		as := envAssignments(ec.Data, name)
		switch {
		case len(as) > 1:
			return manual(ManualSource + " (" + env + " sets " + name + " more than once)")
		case len(as) == 1:
			a := as[0]
			if a.value != current {
				return manual(ManualSource + " (" + env + " sets " + name + " to " + a.value + " but the container runs " + current + ")")
			}
			return TagSource{Kind: SourceEnv, File: env, Var: name, Line: a.line, Col: a.col}
		}
	}
	if op == "" {
		return manual(ManualSource + " (" + name + " is not set in " + env + ")")
	}
	if def != current {
		return manual(ManualSource + " (" + name + " defaults to " + def + " but the container runs " + current + ")")
	}
	return TagSource{Kind: SourceDefault, File: env, Var: name}
}

// splitLines splits on \n; a \r before it stays with the line and is
// ignored when parsing.
func splitLines(b []byte) []string { return strings.Split(string(b), "\n") }

func indentOf(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

func blank(l string) bool {
	t := strings.TrimSpace(l)
	return t == "" || strings.HasPrefix(t, "#")
}

// yamlKey returns the key of a "key:" or "key: value" line, unquoted.
func yamlKey(l string) (key, rest string, ok bool) {
	t := strings.TrimSpace(strings.TrimRight(l, "\r"))
	var k string
	switch {
	case strings.HasPrefix(t, `"`) || strings.HasPrefix(t, `'`):
		q := t[:1]
		end := strings.Index(t[1:], q)
		if end < 0 {
			return "", "", false
		}
		k, t = t[1:end+1], t[end+2:]
		if !strings.HasPrefix(t, ":") {
			return "", "", false
		}
		t = t[1:]
	default:
		i := strings.Index(t, ":")
		if i <= 0 || (i+1 < len(t) && t[i+1] != ' ' && t[i+1] != '\t') {
			return "", "", false
		}
		k, t = t[:i], t[i+1:]
	}
	return k, t, true
}

// findImageLine finds services.<service>.image in a compose file. It
// returns the 1-based line, the value with quotes and comments removed,
// and the value's byte offset in the line.
func findImageLine(data []byte, service string) (int, string, int, bool) {
	lines := splitLines(data)
	i := 0
	for ; i < len(lines); i++ {
		if k, rest, ok := yamlKey(lines[i]); ok && indentOf(lines[i]) == 0 && k == "services" && blank(rest) {
			break
		}
	}
	svcIndent := -1
	in := false
	propIndent := -1
	for i++; i < len(lines); i++ {
		l := lines[i]
		if blank(l) {
			continue
		}
		ind := indentOf(l)
		if ind == 0 {
			break // next top-level key
		}
		if svcIndent < 0 {
			svcIndent = ind
		}
		if ind <= svcIndent {
			k, rest, ok := yamlKey(l)
			in = ok && ind == svcIndent && k == service && blank(rest)
			propIndent = -1
			continue
		}
		if !in {
			continue
		}
		if propIndent < 0 {
			propIndent = ind
		}
		if ind != propIndent {
			continue
		}
		k, _, ok := yamlKey(l)
		if !ok || k != "image" {
			continue
		}
		// The value starts after "image:" (or a quoted key's colon) and
		// its spaces.
		col := ind + len("image")
		if l[ind] == '"' || l[ind] == '\'' {
			col += 2
		}
		col++ // the colon
		for col < len(l) && (l[col] == ' ' || l[col] == '\t') {
			col++
		}
		v := strings.TrimRight(l[col:], "\r")
		if j := strings.Index(v, " #"); j >= 0 {
			v = v[:j]
		}
		v = strings.TrimRight(v, " \t")
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v, col = v[1:len(v)-1], col+1
		}
		if v == "" || strings.ContainsAny(v[:1], "|>&*!\"'") {
			return 0, "", 0, false
		}
		return i + 1, v, col, true
	}
	return 0, "", 0, false
}

// splitImageTag splits an image value at the colon before its tag: the
// last colon outside ${…} that follows the last slash outside ${…}. It
// returns the tag and its offset in value.
func splitImageTag(value string) (string, int, bool) {
	depth, lastSlash, lastColon := 0, -1, -1
	for i := 0; i < len(value); i++ {
		switch {
		case value[i] == '$' && i+1 < len(value) && value[i+1] == '{':
			depth++
			i++
		case value[i] == '}' && depth > 0:
			depth--
		case depth == 0 && value[i] == '/':
			lastSlash = i
		case depth == 0 && value[i] == ':':
			lastColon = i
		case depth == 0 && value[i] == '@':
			return "", 0, false // pinned by digest
		}
	}
	if depth != 0 || lastColon < 0 || lastColon < lastSlash || lastColon == len(value)-1 {
		return "", 0, false
	}
	return value[lastColon+1:], lastColon + 1, true
}

type envAssignment struct {
	line, col int
	value     string
}

// envAssignments finds the lines of a .env file that set name.
func envAssignments(data []byte, name string) []envAssignment {
	var out []envAssignment
	for i, l := range splitLines(data) {
		l = strings.TrimRight(l, "\r")
		col := len(l) - len(strings.TrimLeft(l, " \t"))
		t := l[col:]
		if rest, ok := strings.CutPrefix(t, "export "); ok {
			rest2 := strings.TrimLeft(rest, " ")
			col += len(t) - len(rest2)
			t = rest2
		}
		if !strings.HasPrefix(t, name) {
			continue
		}
		t = t[len(name):]
		col += len(name)
		sp := len(t) - len(strings.TrimLeft(t, " \t"))
		t, col = t[sp:], col+sp
		if !strings.HasPrefix(t, "=") {
			continue
		}
		t, col = t[1:], col+1
		sp = len(t) - len(strings.TrimLeft(t, " \t"))
		t, col = t[sp:], col+sp
		v := t
		switch {
		case strings.HasPrefix(t, `"`) || strings.HasPrefix(t, `'`):
			end := strings.Index(t[1:], t[:1])
			if end < 0 {
				v = "\x00unterminated"
			} else {
				v, col = t[1:end+1], col+1
			}
		default:
			if j := strings.Index(v, " #"); j >= 0 {
				v = v[:j]
			}
			v = strings.TrimRight(v, " \t")
		}
		out = append(out, envAssignment{line: i + 1, col: col, value: v})
	}
	return out
}

// EditTag changes the token a source points to from oldTag to newTag, or
// for a default appends "VAR=newTag" to the .env. It returns the new
// content and a diff that shows only the changed line.
func EditTag(data []byte, exists bool, src TagSource, oldTag, newTag string) ([]byte, string, error) {
	if !tagRe.MatchString(newTag) || !tagRe.MatchString(oldTag) {
		return nil, "", fmt.Errorf("invalid tag %q or %q", oldTag, newTag)
	}
	switch src.Kind {
	case SourceDefault:
		if !varNameRe.MatchString(src.Var) {
			return nil, "", fmt.Errorf("invalid variable %q", src.Var)
		}
		out := append([]byte{}, data...)
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		out = append(out, []byte(src.Var+"="+newTag+"\n")...)
		verb := "appended to"
		if !exists {
			verb = "created"
		}
		return out, fmt.Sprintf("%s %s:\n+%s=%s", verb, src.File, src.Var, newTag), nil
	case SourceLiteral, SourceEnv:
		lines := splitLines(data)
		if src.Line < 1 || src.Line > len(lines) {
			return nil, "", errors.New("the tag's line is gone")
		}
		l := lines[src.Line-1]
		if src.Col < 0 || src.Col+len(oldTag) > len(l) || l[src.Col:src.Col+len(oldTag)] != oldTag {
			return nil, "", fmt.Errorf("line %d of %s no longer has tag %s", src.Line, src.File, oldTag)
		}
		nl := l[:src.Col] + newTag + l[src.Col+len(oldTag):]
		lines[src.Line-1] = nl
		diff := fmt.Sprintf("%s line %d:\n-%s\n+%s", src.File, src.Line, strings.TrimRight(l, "\r"), strings.TrimRight(nl, "\r"))
		if src.Kind == SourceEnv {
			// Only the variable: the rest of a .env line is not logged.
			diff = fmt.Sprintf("%s line %d:\n-%s=%s\n+%s=%s", src.File, src.Line, src.Var, oldTag, src.Var, newTag)
		}
		return []byte(strings.Join(lines, "\n")), diff, nil
	}
	return nil, "", errors.New(ManualSource)
}

// ---- scripts ----

// ReadFilesScript prints each file as "@@FILE <path>", its base64 content
// and "@@END"; "@@NOFILE <path>" for a missing file and "@@BIG <path>" for
// one over MaxReadFile.
func ReadFilesScript(paths []string) (string, error) {
	if len(paths) == 0 {
		return "", errors.New("no files to read")
	}
	var b strings.Builder
	b.WriteString("set -u\nfor f in")
	for _, p := range paths {
		if !validPath(p) {
			return "", fmt.Errorf("invalid path %q", p)
		}
		b.WriteString(" '" + p + "'")
	}
	b.WriteString("; do\n")
	b.WriteString("  if [ ! -f \"$f\" ]; then echo \"@@NOFILE $f\"; continue; fi\n")
	fmt.Fprintf(&b, "  if [ \"$(wc -c < \"$f\")\" -gt %d ]; then echo \"@@BIG $f\"; continue; fi\n", MaxReadFile)
	b.WriteString("  echo \"@@FILE $f\"; base64 < \"$f\"; echo '@@END'\n")
	b.WriteString("done\n")
	return b.String(), nil
}

// ParseFiles reads ReadFilesScript's output.
func ParseFiles(out string) map[string]FileContent {
	m := map[string]FileContent{}
	var cur string
	var buf strings.Builder
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r")
		switch {
		case cur != "" && l == "@@END":
			if data, err := base64.StdEncoding.DecodeString(buf.String()); err == nil {
				m[cur] = FileContent{Exists: true, Data: data}
			}
			cur = ""
			buf.Reset()
		case cur != "":
			buf.WriteString(strings.TrimSpace(l))
		case strings.HasPrefix(l, "@@FILE "):
			cur = strings.TrimPrefix(l, "@@FILE ")
		case strings.HasPrefix(l, "@@NOFILE "):
			m[strings.TrimPrefix(l, "@@NOFILE ")] = FileContent{}
		case strings.HasPrefix(l, "@@BIG "):
			m[strings.TrimPrefix(l, "@@BIG ")] = FileContent{Exists: true, TooBig: true}
		}
	}
	return m
}

func validPath(p string) bool { return composePathRe.MatchString(p) && !strings.Contains(p, "..") }

// Sum is the checksum a bump script compares a file against before it
// writes: the sha256 of its content, or "absent".
func Sum(fc FileContent) string {
	if !fc.Exists {
		return "absent"
	}
	s := sha256.Sum256(fc.Data)
	return hex.EncodeToString(s[:])
}

// BumpWrite is one file a bump rewrites.
type BumpWrite struct {
	Path    string
	Backup  string // <path>.labrat-<job id>
	OldSum  string // Sum of the content the edit was made from
	Content []byte
}

// BumpProject is one compose project's part of a bump: its services move
// from OldRef to NewRef.
type BumpProject struct {
	ProjectUpdate
	OldRef, NewRef string
}

func (p BumpProject) validate() error {
	if err := p.ProjectUpdate.validate(); err != nil {
		return err
	}
	if !imageRefRe.MatchString(p.OldRef) || !imageRefRe.MatchString(p.NewRef) {
		return fmt.Errorf("invalid image reference %q or %q", p.OldRef, p.NewRef)
	}
	return nil
}

// imagesFunc defines imgs(), which prints the images compose resolves for
// the project's services: config --images where compose has it, else the
// image: lines of the rendered config.
func (p BumpProject) imagesFunc(name string) string {
	pre, svc := p.composePrefix(), p.services()
	return name + "() { " + pre + " config --images " + svc + " 2>/dev/null || " + pre + " config " + svc +
		" 2>/dev/null | sed -n 's/^ *image: *//p' | tr -d \"\\\"'\"; }\n"
}

// resolves emits a test that the project's services resolve to want and
// not to not (when set).
func resolves(fn, want, not string) string {
	s := fn + " | grep -qxF '" + want + "'"
	if not != "" {
		s += " && ! " + fn + " | grep -qxF '" + not + "'"
	}
	return s
}

// BumpPreflightScript checks, before a snapshot, that compose is installed,
// the config files exist, each file to edit is a regular writable file (or
// absent, for a .env to create, in a writable directory), and that compose
// still resolves each project's services to the old reference.
func BumpPreflightScript(projects []BumpProject, edit []string) (string, error) {
	if len(projects) == 0 {
		return "", errors.New("nothing to bump")
	}
	var pus []ProjectUpdate
	for _, p := range projects {
		if err := p.validate(); err != nil {
			return "", err
		}
		pus = append(pus, p.ProjectUpdate)
	}
	var b strings.Builder
	b.WriteString(scriptHead(pus))
	for _, f := range edit {
		if !validPath(f) {
			return "", fmt.Errorf("invalid path %q", f)
		}
		b.WriteString("if [ -e '" + f + "' ]; then [ -f '" + f + "' ] && [ -w '" + f + "' ] || { echo 'labrat: " + f +
			" is not a regular writable file' >&2; exit 33; }\n")
		b.WriteString("else [ -w '" + path.Dir(f) + "' ] || { echo 'labrat: cannot create " + f + "' >&2; exit 33; }; fi\n")
	}
	for i, p := range projects {
		fn := fmt.Sprintf("imgs%d", i)
		b.WriteString(p.imagesFunc(fn))
		b.WriteString(resolves(fn, p.OldRef, "") + " || { echo 'labrat: compose no longer resolves " + p.Project +
			" to " + p.OldRef + "' >&2; exit 34; }\n")
	}
	b.WriteString("echo \"labrat: compose is $dc\"\n")
	return b.String(), nil
}

// BumpScript applies a bump: it checks every file is unchanged since it
// was read (exit 31), backs each up beside itself, writes the new content
// in place (keeping the file's inode, owner and mode), and checks compose
// now resolves every project's services to the new reference. If not, it
// restores the files and exits 30 with nothing recreated. Then it pulls
// the new images (restoring the files and exiting 35 if a pull fails) and
// recreates the services. It prints "@@OLD <container> <image id>" for
// each service's container first, like UpdateScript.
func BumpScript(projects []BumpProject, writes []BumpWrite) (string, error) {
	if len(projects) == 0 || len(writes) == 0 {
		return "", errors.New("nothing to bump")
	}
	var pus []ProjectUpdate
	for _, p := range projects {
		if err := p.validate(); err != nil {
			return "", err
		}
		pus = append(pus, p.ProjectUpdate)
	}
	var b strings.Builder
	b.WriteString(scriptHead(pus))
	b.WriteString("command -v sha256sum >/dev/null 2>&1 || { echo 'labrat: sha256sum is not installed' >&2; exit 32; }\n")
	b.WriteString("sum() { if [ -e \"$1\" ]; then sha256sum \"$1\" | cut -d' ' -f1; else echo absent; fi; }\n")
	var restore strings.Builder
	for _, w := range writes {
		if !validPath(w.Path) || !validPath(w.Backup) || !strings.HasPrefix(w.Backup, w.Path+".labrat-") {
			return "", fmt.Errorf("invalid path %q or backup %q", w.Path, w.Backup)
		}
		if w.OldSum != "absent" && !sha256Re.MatchString(w.OldSum) {
			return "", fmt.Errorf("invalid checksum for %s", w.Path)
		}
		if len(w.Content) > MaxEditFile {
			return "", fmt.Errorf("%s is too large to edit", w.Path)
		}
		b.WriteString("[ \"$(sum '" + w.Path + "')\" = '" + w.OldSum + "' ] || { echo 'labrat: " + w.Path +
			" changed since labrat read it: nothing was changed' >&2; exit 31; }\n")
		if w.OldSum == "absent" {
			restore.WriteString("  rm -f '" + w.Path + "'\n")
		} else {
			restore.WriteString("  [ -f '" + w.Backup + "' ] && cat '" + w.Backup + "' > '" + w.Path + "'\n")
		}
	}
	b.WriteString("restore() {\n" + restore.String() + "  :\n}\n")
	for _, w := range writes {
		tmp := w.Backup + ".new"
		if w.OldSum != "absent" {
			b.WriteString("cp -p '" + w.Path + "' '" + w.Backup + "' || { echo 'labrat: cannot back up " + w.Path + "' >&2; exit 32; }\n")
		}
		b.WriteString("printf '%s' '" + base64.StdEncoding.EncodeToString(w.Content) + "' | base64 -d > '" + tmp + "' && cat '" +
			tmp + "' > '" + w.Path + "' && rm -f '" + tmp + "' || { rm -f '" + tmp + "'; restore; echo 'labrat: cannot write " +
			w.Path + ": restored' >&2; exit 32; }\n")
		b.WriteString("echo 'labrat: edited " + w.Path + "'\n")
	}
	for i, p := range projects {
		fn := fmt.Sprintf("imgs%d", i)
		b.WriteString(p.imagesFunc(fn))
		b.WriteString(resolves(fn, p.NewRef, p.OldRef) + " || { restore; echo 'labrat: compose does not resolve " + p.Project +
			" to " + p.NewRef + " after the edit: files restored, nothing recreated' >&2; exit 30; }\n")
	}
	for _, p := range projects {
		pre, svc := p.composePrefix(), p.services()
		for _, s := range p.Services {
			b.WriteString("for c in $(docker ps -aq --filter 'label=com.docker.compose.project=" + p.Project +
				"' --filter 'label=com.docker.compose.service=" + s + "'); do\n")
			b.WriteString("  echo \"@@OLD $(docker inspect --format '{{.Name}} {{.Image}}' \"$c\")\"\n")
			b.WriteString("done\n")
		}
		b.WriteString("echo 'labrat: pulling " + p.NewRef + "'\n")
		b.WriteString(pre + " pull --ignore-buildable " + svc + " 2>&1 || " + pre + " pull " + svc + " 2>&1 || { restore; echo 'labrat: pull of " +
			p.NewRef + " failed: files restored, nothing recreated' >&2; exit 35; }\n")
	}
	b.WriteString("rc=0\n")
	for _, p := range projects {
		b.WriteString("echo 'labrat: recreating " + p.Project + ": " + strings.Join(p.Services, " ") + "'\n")
		b.WriteString(p.composePrefix() + " up -d --no-deps " + p.services() + " 2>&1 || { echo 'labrat: up failed for " + p.Project + "'; rc=1; }\n")
	}
	b.WriteString("exit $rc\n")
	return b.String(), nil
}

// BumpRestore is one file a bump rollback puts back.
type BumpRestore struct {
	Path    string
	Backup  string
	Created bool // the bump created the file: remove it
}

// BumpRollbackScript restores the files a bump changed and recreates the
// services from the old tag's image, which old-image pruning never
// removes. A missing backup fails it (exit 36) with nothing changed.
func BumpRollbackScript(projects []ProjectUpdate, restores []BumpRestore) (string, error) {
	if len(projects) == 0 || len(restores) == 0 {
		return "", errors.New("nothing to roll back")
	}
	for _, p := range projects {
		if err := p.validate(); err != nil {
			return "", err
		}
	}
	var b strings.Builder
	b.WriteString(scriptHead(projects))
	for _, r := range restores {
		if !validPath(r.Path) || !validPath(r.Backup) || !strings.HasPrefix(r.Backup, r.Path+".labrat-") {
			return "", fmt.Errorf("invalid path %q or backup %q", r.Path, r.Backup)
		}
		if !r.Created {
			b.WriteString("[ -f '" + r.Backup + "' ] || { echo 'labrat: backup " + r.Backup + " is gone: nothing was changed' >&2; exit 36; }\n")
		}
	}
	for _, r := range restores {
		if r.Created {
			b.WriteString("rm -f '" + r.Path + "' && echo 'labrat: removed " + r.Path + "'\n")
		} else {
			b.WriteString("cat '" + r.Backup + "' > '" + r.Path + "' && echo 'labrat: restored " + r.Path + " from " + r.Backup + "'\n")
		}
	}
	b.WriteString("rc=0\n")
	for _, p := range projects {
		b.WriteString(p.composePrefix() + " up -d --no-deps " + p.services() + " 2>&1 || rc=1\n")
	}
	b.WriteString("exit $rc\n")
	return b.String(), nil
}

// RetagRef returns imageRef with its tag replaced by tag.
func RetagRef(imageRef, tag string) (string, error) {
	if !tagRe.MatchString(tag) {
		return "", fmt.Errorf("invalid tag %q", tag)
	}
	ref, err := ParseRef(imageRef)
	if err != nil {
		return "", err
	}
	if ref.Digest != "" {
		return "", errors.New("image is pinned to a digest")
	}
	i := strings.LastIndex(imageRef, ":")
	if i <= strings.LastIndex(imageRef, "/") {
		return imageRef + ":" + tag, nil
	}
	return imageRef[:i+1] + tag, nil
}

// ---- eligibility and risk ----

// BumpEligible decides whether a container can move to the group's tag.
func BumpEligible(class string, cmp Compose, optOut, excluded, self bool, group string, cand TagCandidates, src TagSource) Eligibility {
	target := cand.Patch
	if group == BumpNext {
		target = cand.Next
	}
	switch {
	case self:
		return Eligibility{Reason: "this is labrat's own container"}
	case class == ClassCustom:
		return Eligibility{Reason: "custom image: raise the version in its build"}
	case class == ClassPinned:
		return Eligibility{Reason: "pinned to a digest"}
	case class != ClassOffShelf:
		return Eligibility{Reason: "update class is unknown"}
	case optOut:
		return Eligibility{Reason: "labeled " + UpdateLabel + "=false"}
	case excluded:
		return Eligibility{Reason: "excluded from updates in labrat"}
	case cmp.Missing:
		return Eligibility{Reason: "its compose files are gone: this looks like a leftover, remove it instead"}
	case target == "" && group == BumpNext:
		return Eligibility{Reason: "no next release"}
	case target == "":
		return Eligibility{Reason: "no newer patch"}
	case !cmp.Managed():
		return Eligibility{Manual: true, Reason: "manual: not started by compose; recreate it on the new tag yourself"}
	case src.Kind == SourceManual || src.Kind == "":
		note := src.Note
		if note == "" {
			note = ManualSource
		}
		return Eligibility{Manual: true, Reason: note}
	}
	return Eligibility{OK: true}
}

// AssessBump scores moving a container to newTag: an update's risk plus 20
// for a patch or 40 for the next release, which never runs in bulk.
func AssessBump(imageRef string, escape []string, group, newTag string) UpdateRisk {
	r := AssessUpdate(imageRef, escape)
	ref, err := ParseRef(imageRef)
	if err != nil {
		return r
	}
	label, add := "patch", 20
	if group == BumpNext {
		label, add = "next release", 40
		r.NoBulk = true
	}
	r.Reasons[0] = "moves tag " + ref.Tag + " → " + newTag + " (" + label + ")"
	r.Score = min(r.Score+add, 100)
	if group == BumpNext {
		r.Reasons = append(r.Reasons, "next release: read the release notes first; never in bulk")
	}
	return r
}

// SortedKeys returns a map's keys in order.
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Identity providers: a file-restore rollback of one is risky because its
// database may already have been migrated by the new version.
var idpImages = []string{"authentik", "keycloak", "authelia"}

// RestoreNeedsConfirm reports whether rolling a bump back by restoring its
// files needs a second confirmation: for a stateful image or an identity
// provider the new version may have migrated data the old one cannot read,
// and the guest snapshot is the safe rollback.
func RestoreNeedsConfirm(imageRef string) bool {
	ref, err := ParseRef(imageRef)
	if err != nil {
		return true
	}
	return matchImage(ref.Repo, statefulImages) || matchImage(ref.Repo, idpImages)
}
