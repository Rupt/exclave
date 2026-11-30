// The loader's search for a library, as the tree's own loader makes it (DESIGN.md 10.3). It takes
// the machine's default directories, DT_RPATH and DT_RUNPATH with their tokens expanded,
// ld.so.cache, and the directories the loader names for itself. The file also finds the glibc a
// tree carries, by its banner. The static check and prune ask it.

package main

import (
	"bytes"
	"math"
	"os"
	"runtime"
	"strings"

	"exclave/unpack/ldcache"

	"exclave/tool/format"
)

// ---------------------------------------------------------------- machines (7.1)

type machine struct {
	eMachine       int
	uname, triplet string   // uname -m, which glibc's loader substitutes for $PLATFORM; the multiarch triplet
	glibcLoader    string   // glibc's loader, as a program's ELF interpreter names it
	hwcaps         []string // the glibc-hwcaps subdirectories searched first, best first
	cpus           []string // the levels a manifest's cpu may name: the ones this machine's launcher knows (7.7)
}

// muslLoader is musl's loader for the machine, which a musl tree's programs name.
func (m machine) muslLoader() string { return "/lib/ld-musl-" + m.uname + ".so.1" }

var machines = []machine{
	{ldcache.EMX8664, "x86_64", "x86_64-linux-gnu", "/lib64/ld-linux-x86-64.so.2",
		[]string{"glibc-hwcaps/x86-64-v4", "glibc-hwcaps/x86-64-v3", "glibc-hwcaps/x86-64-v2"},
		[]string{"x86-64", "x86-64-v2", "x86-64-v3", "x86-64-v4"}},
	{ldcache.EMAarch64, "aarch64", "aarch64-linux-gnu", "/lib/ld-linux-aarch64.so.1", nil,
		[]string{"aarch64", "armv8-a", "armv8.1-a", "armv8.2-a"}},
}

// launcherMachine is the exclave's launcher's machine, the command's own until a launcher is read.
var launcherMachine = ownMachine()

func ownMachine() *machine {
	if runtime.GOARCH == "arm64" {
		return &machines[1]
	}
	return &machines[0]
}

// machineOfLauncher reads the exclave's machine from its launcher (10.1). The checks read the tree
// as that machine's loader would, so an exclave of another architecture is wrapped and checked
// here. A launcher for a machine the table lacks is refused.
func machineOfLauncher(ex string) {
	ld := pathJoin(ex, format.LauncherFile)
	e, rc, _, _ := elfRead(ld)
	if rc != elfOK {
		return
	}
	for i := range machines {
		if machines[i].eMachine == e.machine {
			launcherMachine = &machines[i]
			return
		}
	}
	fail("%s is a launcher for machine %d, which this command does not know", ld, e.machine)
}

// defaultDirs are glibc's default directories on Debian and Fedora, for a loader that carries no
// table of them.
func defaultDirs() []string {
	t := launcherMachine.triplet
	return []string{"/lib/" + t, "/usr/lib/" + t, "/lib64", "/usr/lib64", "/lib", "/usr/lib"}
}

// expand makes glibc's substitutions in an RPATH, a RUNPATH or a DT_NEEDED path (dl-load.c), each
// made over the whole string in turn.
func expand(s, origin string) string {
	lib := "lib/" + launcherMachine.triplet
	for _, sub := range [][2]string{
		{"$ORIGIN", origin}, {"${ORIGIN}", origin}, {"$LIB", lib}, {"${LIB}", lib},
		{"$PLATFORM", launcherMachine.uname}, {"${PLATFORM}", launcherMachine.uname},
	} {
		s = strings.ReplaceAll(s, sub[0], sub[1])
	}
	return s
}

// ---------------------------------------------------------------- the loader's search

func isPayloadFile(root, v string) bool {
	st, err := os.Stat(treePayload(root, v))
	return err == nil && st.Mode().IsRegular()
}

// searchDir is the first of the tree's files the loader would take in directory d for name, its
// hwcaps subdirectories first.
func searchDir(root, d, name string) string {
	for i := 0; i <= len(launcherMachine.hwcaps); i++ {
		sub := d
		if i < len(launcherMachine.hwcaps) {
			sub = pathJoin(d, launcherMachine.hwcaps[i])
		}
		if r := treeResolve(root, pathJoin(sub, name), true, nil); r != "" && isPayloadFile(root, r) {
			return r
		}
	}
	return ""
}

func splitAdd(out *[]string, list, origin string) {
	for part := range strings.SplitSeq(list, ":") {
		if part != "" && len(part) < pathMax { // a part longer than a path can be names no directory
			*out = append(*out, expand(part, origin))
		}
	}
}

// A search is the loader's search in one tree.
type search struct {
	root     string
	cache    []cacheEntry
	defaults []string
	interp   *string    // the loader's virtual path, or nil for a static program
	own      *ownership // with hostHits, to find searched directories that are the host's
	hostHits *[]string
}

// findLibrary is the virtual path the loader would load for a DT_NEEDED entry, or "". The loader
// satisfies its own soname without a search, and loads a name with a slash as a path. Any other
// name goes through glibc's search, in order:
//
//   - RPATH, with those inherited, unless there is a RUNPATH;
//   - RUNPATH;
//   - the cache;
//   - the default directories.
func findLibrary(s *search, name string, e *elfFile, vpath string, rpaths []string) string {
	if s.interp != nil && name == basenameOf(*s.interp) {
		if r := treeResolve(s.root, *s.interp, true, nil); r != "" {
			return r
		}
	}
	if strings.Contains(name, "/") { // glibc expands the tokens in a path first (dl-load.c); musl does not
		use := name
		if s.interp != nil && !strings.Contains(basenameOf(*s.interp), "musl") {
			use = normpath(expand(name, dirnameOf(vpath)))
		}
		if strings.HasPrefix(use, "/") {
			return treeResolve(s.root, use, true, nil)
		}
		return ""
	}
	origin := dirnameOf(vpath)
	var dirs []string
	if e.runpath == nil {
		if e.rpath != nil {
			splitAdd(&dirs, *e.rpath, origin)
		}
		for _, r := range rpaths {
			splitAdd(&dirs, r, origin)
		}
	} else {
		splitAdd(&dirs, *e.runpath, origin)
	}
	hit := func(d string) {
		if s.hostHits != nil && hostOwned(normpath(d), s.own) {
			*s.hostHits = append(*s.hostHits, d)
		}
	}
	for _, d := range dirs {
		hit(d)
		if found := searchDir(s.root, d, name); found != "" {
			return found
		}
	}
	for _, c := range s.cache {
		if c.soname != name {
			continue
		}
		if r := treeResolve(s.root, c.path, true, nil); r != "" && isPayloadFile(s.root, r) {
			return r
		}
	}
	for _, d := range s.defaults {
		hit(d)
		if found := searchDir(s.root, d, name); found != "" {
			return found
		}
	}
	return ""
}

// ---------------------------------------------------------------- the loader's own directories

// loaderDirs reads the default search directories of the tree's loader from the loader file.
// glibc's build writes them into the loader as a table of consecutive strings, each `/.../`. It is
// the table `--list-diagnostics` prints as path.system_dirs, read as unpack reads it for the
// tree's ld.so.cache (ldcache.TrustedDirs). musl's directories are fixed.
//
// Nothing of the tree runs, so a loader of another machine is read like this one's (10.3). The
// loader read is the file PT_INTERP names in the tree, never a host file an absolute link names.
// For a loader without the table, loaderDirs assumes Debian's and Fedora's defaults and returns
// the reason.
func loaderDirs(root string, interp *string) ([]string, string) {
	if interp == nil {
		return defaultDirs(), ""
	}
	if strings.Contains(basenameOf(*interp), "musl") {
		return []string{"/lib", "/usr/local/lib", "/usr/lib"}, ""
	}
	r := treeResolve(root, *interp, true, nil)
	if r == "" {
		r = *interp
	}
	loader := treePayload(root, r)
	var data []byte
	if st, err := os.Stat(loader); err == nil && st.Mode().IsRegular() {
		data = readFile(loader)
	}
	if out := ldcache.TrustedDirs(data); len(out) > 0 {
		for i, d := range out { // as a search names them, without the slash that ends each in the table
			for len(d) > 1 && d[len(d)-1] == '/' {
				d = d[:len(d)-1]
			}
			out[i] = d
		}
		return out, ""
	}
	out := defaultDirs()
	return out, "the loader " + *interp + " carries no table of search directories (not glibc's?): " +
		strings.Join(out, ":") + " assumed"
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// digits parses the decimal number at data[t:] and says where it ends. A number past an int32's
// range is read as its largest.
func digits(data []byte, t int) (int, int) {
	var v int64
	end := t
	for end < len(data) && isDigit(data[end]) {
		if d := int64(data[end] - '0'); v > (math.MaxInt64-d)/10 {
			v = math.MaxInt64
		} else {
			v = v*10 + d
		}
		end++
	}
	return int(min(v, math.MaxInt32)), end
}

// glibcVersion is the major and minor version that libc.so.6 in the default directories names in
// its first banner of the form GNU C Library (...) [WORD ]release version M.N.
func glibcVersion(root string) (int, int, bool) {
	for _, d := range defaultDirs() {
		r := treeResolve(root, pathJoin(d, "libc.so.6"), true, nil)
		if r == "" || !isPayloadFile(root, r) {
			continue
		}
		data := readFile(treePayload(root, r))
		n := len(data)
		const lead, rv = "GNU C Library (", "release version "
		for c := 0; ; {
			i := bytes.Index(data[c:], []byte(lead))
			if i < 0 {
				break
			}
			c += i + len(lead)
			q := c
			for q < n && data[q] != ')' {
				q++
			}
			t := q + 1
			if q >= n || t >= n || data[t] != ' ' {
				continue
			}
			t++
			w := t
			for w < n && (isAlnum(data[w]) || data[w] == '_') {
				w++
			}
			if w > t && w < n && data[w] == ' ' && n-(w+1) >= len(rv) && string(data[w+1:w+1+len(rv)]) == rv {
				t = w + 1
			}
			if n-t < len(rv) || string(data[t:t+len(rv)]) != rv {
				continue
			}
			t += len(rv)
			a, end := digits(data, t)
			if end == t || end+1 >= n || data[end] != '.' || !isDigit(data[end+1]) {
				continue
			}
			b, _ := digits(data, end+1)
			return a, b, true
		}
	}
	return 0, 0, false
}
