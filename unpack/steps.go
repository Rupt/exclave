// The steps that make a tree from package files (DESIGN.md 10.1):
//
//   - extraction;
//   - synthesis of what maintainer scripts would have made;
//   - stripping the volatile directories;
//   - the dependency report;
//   - the hashes file's pkg records.

package unpack

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
	"lukechampine.com/blake3"

	"exclave/tool/format"
	"exclave/unpack/deb"
	"exclave/unpack/reader"
	"exclave/unpack/root"
)

// mergedUsr are the directories Debian's and Fedora's merged /usr links into usr/.
var mergedUsr = []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"}

var aliasRe = regexp.MustCompile("^(" + strings.Join(mergedUsr, "|") + ")(/|$)")

// usrKey is the path rel names under a merged /usr, where /lib/x and /usr/lib/x are one file.
func usrKey(rel string) string { return aliasRe.ReplaceAllString(rel, "usr/$1$2") }

// refusing turns a tree that cannot hold what the packages ask into unpack's refusal.
func refusing(err error) error {
	if re, ok := errors.AsType[*root.Error](err); ok {
		return &refusal{Msg: re.Msg}
	}
	return err
}

// extract extracts every package's payload into the tree at rootPath, after making the
// merged-/usr links (10.1).
//
// Paths resolve with the tree as their root (package root), so a symlink a package ships leads
// nowhere outside it. A regular file shipped by two packages is an error unless one declares
// Replaces on the other. The /lib and /usr/lib spellings of a path count as one. A renaming
// diversion is refused, but for those a package makes for itself (extractInto). A file that would
// leave the output's filesystem short of room is refused too. log gets one line per special file
// skipped.
func extract(rootPath string, packages []*Package, log logger) error {
	if err := os.MkdirAll(rootPath, 0o777); err != nil {
		return err
	}
	r, err := root.Open(rootPath)
	if err != nil {
		return err
	}
	defer r.Close()
	return refusing(extractInto(r, packages, log))
}

var (
	divertRe        = regexp.MustCompile(`--(remove|list|listpackage|truename)\b`)
	divertPackageRe = regexp.MustCompile(`--package(?:\s+|=)(\S+)`)
)

// unreadDiversion is whether a dpkg-divert line diverts a path the rule cannot read, one built
// from shell variables, on behalf of the package name (its --package). Such a diversion moves
// other packages' files at the path aside for name's own. Where no other package of the set ships
// a file that name ships, it has nothing to move, whatever the path.
func unreadDiversion(line, name string) bool {
	m := divertPackageRe.FindStringSubmatch(line)
	if m == nil || strings.Trim(m[1], `"'`) != name {
		return false
	}
	fields := strings.Fields(line[strings.Index(line, "dpkg-divert"):])
	last := strings.TrimRight(fields[len(fields)-1], ";")
	return strings.ContainsAny(last, "$`")
}

// diversion is a renaming diversion a package makes for itself of a literal path: every other
// package's file at the path, by its /usr-merged spelling, lands at to, the diverted name.
type diversion struct{ pkg, to string }

// literalDiversion reads `dpkg-divert --package NAME --rename --divert TO [--add] PATH` with both
// paths literal and absolute. It returns PATH's /usr-merged spelling and TO, both relative to the
// root. ok is false for any other form.
func literalDiversion(line, name string) (key, to string, ok bool) {
	fields := strings.Fields(line[strings.Index(line, "dpkg-divert"):])[1:]
	var pkg, path string
	for i := 0; i < len(fields); i++ {
		f := strings.TrimRight(fields[i], ";")
		switch {
		case f == "--package" && i+1 < len(fields):
			i++
			pkg = fields[i]
		case strings.HasPrefix(f, "--package="):
			pkg = f[len("--package="):]
		case f == "--divert" && i+1 < len(fields):
			i++
			to = fields[i]
		case strings.HasPrefix(f, "--divert="):
			to = f[len("--divert="):]
		case f == "--rename" || f == "--add" || f == "--quiet":
		case strings.HasPrefix(f, "-") || path != "":
			return "", "", false
		default:
			path = f
		}
	}
	if pkg != name || !strings.HasPrefix(path, "/") || !strings.HasPrefix(to, "/") ||
		strings.ContainsAny(path+to, "$`\"'*?[") {
		return "", "", false
	}
	key, err := safeRel(path)
	if err != nil || key == "" {
		return "", "", false
	}
	if to, err = safeRel(to); err != nil || to == "" {
		return "", "", false
	}
	return usrKey(key), to, true
}

// extractInto extracts into the open tree. owner, the package that owns each extracted path by its
// /usr-merged spelling, tells a file shipped twice from one replaced.
func extractInto(r *root.Root, packages []*Package, log logger) error {
	if err := r.Makedirs("usr"); err != nil {
		return err
	}
	// A symlink that one package ships at a path under which other packages ship files, as Fedora
	// 42's usr/sbin -> bin, is made before anything is extracted, as the merged-usr links are.
	// Those files then land where the link points, whatever the order of the packages. A package's
	// own files under its own link count too.
	links := map[string]string{}
	parents := map[string]bool{}
	// the files' declared sizes: a set that cannot fit is refused before it is written. The free
	// space is asked once per package and whenever the total has grown by 64 MiB since it was asked.
	var total, asked int64
	for i, sc := range scanAll(packages) {
		pkg := packages[i]
		for _, m := range sc.members {
			if m.kind == reader.File {
				total += m.size
				if total-asked >= 64<<20 {
					what := fmt.Sprintf("the files up to /%s in %s declare", m.rel, pkg.Name)
					if err := r.Room(total, what); err != nil {
						return err
					}
					asked = total
				}
			}
			if m.kind == reader.Symlink {
				links[m.rel] = m.linkname
			} else if m.kind != reader.Dir {
				parts := strings.Split(m.rel, "/")
				for i := 1; i < len(parts); i++ {
					parents[strings.Join(parts[:i], "/")] = true
				}
			}
		}
		if sc.err != nil {
			return sc.err
		}
		if err := r.Room(total, fmt.Sprintf("the files of the packages up to %s declare", pkg.Name)); err != nil {
			return err
		}
		asked = total
	}
	merged := map[string]bool{}
	for _, d := range mergedUsr {
		merged["usr/"+d] = true
	}
	// Debian's and Fedora's merged /usr; Alpine's directories are its own
	allMerged := true
	for _, p := range packages {
		if !p.Reader.MergedUsr() {
			allMerged = false
		}
	}
	if allMerged {
		for _, d := range mergedUsr {
			// unless a package ships usr/<d> itself as a link (Fedora 42's usr/sbin -> bin)
			if _, ok := links["usr/"+d]; !ok {
				if err := r.Makedirs("usr/" + d); err != nil {
					return err
				}
			}
			if !r.Lexists(d) {
				if err := r.Symlink("usr/"+d, d); err != nil {
					return err
				}
			}
		}
	}
	linkPaths := make([]string, 0, len(links))
	for rel := range links {
		linkPaths = append(linkPaths, rel)
	}
	sort.Strings(linkPaths)
	for _, rel := range linkPaths {
		target := links[rel]
		if (parents[rel] || merged[rel]) && !strings.HasPrefix(target, "/") &&
			!hasPart(target, "..") && !r.Lexists(rel) {
			if err := r.Symlink(target, rel); err != nil {
				return err
			}
		}
	}
	owner := map[string]string{}
	replaces := map[string]map[string]bool{}
	diverts := map[string]string{}    // a package with a diversion unpack cannot read, and its line
	literal := map[string]diversion{} // a path's /usr-merged spelling, diverted by a package for itself
	var hardlinks []pending
	// 10.1 step 2: a diversion that renames a file changes where the tree must hold it, and dpkg's
	// database is not reproduced here. The scripts are read before anything is extracted.
	//
	//   - Diversions with --no-rename, and the merged-usr and zutils transitions every noble
	//     closure carries, leave a fresh tree unchanged.
	//   - One a package makes for itself of a literal path, as postgresql-common's of libpq-dev's
	//     pg_config, puts every other package's file at the path under the diverted name, whatever
	//     the order, as dpkg would.
	//   - One of a path the rule cannot read, as vim-runtime's of vim-tiny's help files, is refused
	//     only where another package ships a file it ships too, which extractPackage finds.
	//   - Every other renaming diversion is refused.
	for _, pkg := range packages {
		name, scripts := pkg.Name, pkg.Scripts
		for _, sname := range []string{"preinst", "postinst"} {
			for line := range strings.SplitSeq(strings.ReplaceAll(scripts[sname], "\\\n", " "), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "#") || !strings.Contains(line, "dpkg-divert") {
					continue
				}
				if divertRe.MatchString(line) || strings.Contains(line, "--no-rename") ||
					strings.Contains(line, ".usr-is-merged") {
					continue
				}
				if unreadDiversion(line, name) {
					diverts[name] = cut(strings.TrimSpace(line), 100)
					continue
				}
				if key, to, ok := literalDiversion(line, name); ok {
					if d, dup := literal[key]; dup && d.pkg != name {
						return refuse("%s and %s both divert /%s; diversions are refused (docs/DESIGN.md 10.1)",
							d.pkg, name, key)
					}
					literal[key] = diversion{name, to}
					continue
				}
				return refuse("%s adds a renaming diversion in its %s (%s); diversions are refused "+
					"(docs/DESIGN.md 10.1)", name, sname, cut(strings.TrimSpace(line), 100))
			}
		}
	}
	for _, pkg := range packages {
		name := pkg.Name
		groups, err := pkg.Reader.ParseDeps(pkg.Fields["Replaces"])
		if err != nil {
			return err
		}
		replaces[name] = map[string]bool{}
		for _, alts := range groups {
			for _, a := range alts {
				replaces[name][a.Name] = true
			}
		}
		t, err := pkg.Reader.OpenData(pkg.Path)
		if err != nil {
			return err
		}
		if err := extractPackage(r, t, name, replaces, diverts, literal, owner, &hardlinks, log); err != nil {
			t.Close()
			return err
		}
		t.Close()
	}
	for _, n := range slices.Sorted(maps.Keys(diverts)) {
		log(fmt.Sprintf("note: %s adds a renaming diversion the rule cannot read (%s); no other package "+
			"of the set ships a file it ships, so it moves nothing", n, diverts[n]))
	}
	for _, h := range hardlinks {
		if r.Lexists(h.dst) {
			if err := r.Remove(h.dst); err != nil {
				return err
			}
		}
		// the member the archive names, never what a shipped symlink there points at
		if err := r.Link(h.src, h.dst); err != nil {
			return err
		}
	}
	return nil
}

// scan is what the first pass reads of one package: each member's path, kind, size and link
// target, in the archive's order, up to the first that cannot be read, and why.
type scan struct {
	members []scanned
	err     error
}

type scanned struct {
	rel, linkname string
	kind          reader.Kind
	size          int64
}

// scanAll scans every package on several goroutines, each package read whole by one, since nothing
// is written meanwhile. extractInto takes the scans in the packages' order. What it makes of them,
// the first failure too, is then what reading one package after another would give.
func scanAll(packages []*Package) []scan {
	out := make([]scan, len(packages))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(packages)) { // the command's cap on threads, main's
		wg.Go(func() {
			for {
				i := int(next.Add(1) - 1)
				if i >= len(packages) {
					return
				}
				out[i] = scanPackage(packages[i])
			}
		})
	}
	wg.Wait()
	return out
}

func scanPackage(pkg *Package) (sc scan) {
	t, err := pkg.Reader.OpenData(pkg.Path)
	if err != nil {
		sc.err = err
		return sc
	}
	defer t.Close()
	for {
		m, err := t.Next()
		if err == io.EOF {
			return sc
		}
		if err != nil {
			sc.err = err
			return sc
		}
		rel, err := safeRel(m.Name)
		if err != nil {
			sc.err = err
			return sc
		}
		if rel != "" {
			sc.members = append(sc.members, scanned{rel, m.Linkname, m.Kind, m.Size})
		}
	}
}

// pending is a hard link to make once every member is extracted: the entry it names, and its path.
type pending struct{ src, dst string }

func extractPackage(r *root.Root, t reader.Archive, name string, replaces map[string]map[string]bool,
	diverts map[string]string, literal map[string]diversion, owner map[string]string, hardlinks *[]pending,
	log logger) error {
	for {
		m, err := t.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		rel, err := safeRel(m.Name)
		if err != nil {
			return err
		}
		if rel == "" {
			continue
		}
		key := usrKey(rel)
		if d, ok := literal[key]; ok && d.pkg != name && m.Kind != reader.Dir {
			log(fmt.Sprintf("%s's /%s diverted to /%s by %s", name, rel, d.to, d.pkg))
			rel, key = d.to, usrKey(d.to) // another package's file: diverted
		}
		if m.Kind == reader.Dir {
			if r.IsLink(rel) && r.IsDir(rel) {
				continue
			}
			if r.Lexists(rel) && !r.IsDir(rel) {
				return refuse("%s ships the directory /%s where a file stands", name, rel)
			}
			if err := r.Makedirs(rel); err != nil {
				return err
			}
			// the member's mode, with the owner's rwx: a tree must stay traversable by its owner
			if err := r.ChmodDir(rel, uint32(m.Mode&0o777)|0o700); err != nil {
				return err
			}
			continue
		}
		if r.Lexists(rel) && (r.IsLink(rel) || !r.IsDir(rel)) {
			prev := owner[key]
			for _, p := range []string{prev, name} {
				if line, ok := diverts[p]; ok && prev != "" && prev != name {
					return refuse("%s adds a renaming diversion the rule cannot read (%s), and %s and %s both "+
						"ship /%s; diversions are refused (docs/DESIGN.md 10.1)", p, line, prev, name, rel)
				}
			}
			if m.Kind == reader.Symlink && r.IsLink(rel) {
				if target, err := r.Readlink(rel); err == nil && target == m.Linkname {
					// identical symlink from two packages, or a merged-usr link: normal
					continue
				}
			}
			if r.IsLink(rel) && r.IsDir(rel) && m.Kind != reader.Symlink {
				return refuse("%s ships /%s over a directory symlink", name, rel)
			}
			switch {
			case prev != "" && replaces[name][prev]:
				if err := r.Remove(rel); err != nil { // this package replaces the previous owner's file
					return err
				}
			case prev != "" && replaces[prev][name]:
				continue // the previous owner replaces ours: keep theirs
			case prev != "":
				return refuse("%s and %s both ship /%s and neither declares Replaces", prev, name, rel)
			default:
				if err := r.Remove(rel); err != nil {
					return err
				}
			}
		}
		switch m.Kind {
		case reader.Symlink:
			if err := r.Symlink(m.Linkname, rel); err != nil {
				return err
			}
		case reader.Hardlink:
			src, err := safeRel(m.Linkname)
			if err != nil {
				return err
			}
			// the entry it names was diverted with it, as dpkg diverts a hard link's target
			if d, ok := literal[usrKey(src)]; ok && d.pkg != name {
				src = d.to
			}
			*hardlinks = append(*hardlinks, pending{src, rel})
		case reader.File:
			f, err := r.Create(rel, m.Size)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, t.Open()); err != nil {
				f.Close()
				return err
			}
			// setuid and setgid are meaningless under no_new_privs. A tree stays readable by its
			// owner (Fedora ships /etc/gshadow as 0000).
			if err := f.Chmod(os.FileMode(m.Mode&0o777) | 0o400); err != nil {
				f.Close()
				return err
			}
			if err := futimens(int(f.Fd()), unix.Timespec{Sec: m.Mtime, Nsec: m.MtimeNS}); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		default:
			log(fmt.Sprintf("skipping special file /%s from %s", rel, name))
			continue
		}
		owner[key] = name
	}
}

// futimens sets the access and modification times of the open file fd to t: utimensat on the
// descriptor with no path, as glibc's futimens is.
func futimens(fd int, t unix.Timespec) error {
	ts := [2]unix.Timespec{t, t}
	if _, _, e := unix.Syscall6(unix.SYS_UTIMENSAT, uintptr(fd), 0, uintptr(unsafe.Pointer(&ts)), 0, 0, 0); e != 0 {
		return e
	}
	return nil
}

func hasPart(path, part string) bool {
	return slices.Contains(strings.Split(path, "/"), part)
}

// cut returns the first n characters of s, as Python's s[:n] does.
func cut(s string, n int) string {
	runes := []rune(s)
	if len(runes) > n {
		return string(runes[:n])
	}
	return s
}

// ---------------------------------------------------------------- the volatile directories (step 4)

// stripVolatile removes what the packages shipped in the volatile directories, which are the
// host's (8.1). A link standing at one is left as the package made it, and the path resolves with
// the tree as its root, so nothing outside it is removed. The empty directories, and the identity
// files, are the placeholders `exclave wrap` adds where the tree lacks them.
func stripVolatile(rootPath string) error {
	r, err := root.Open(rootPath)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, d := range format.VolatileDirs {
		if r.Lexists(d) && !r.IsLink(d) {
			if err := r.Rmtree(d); err != nil {
				return refusing(err)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- the dependency report (10.1)

// dependencyReport returns a line for every Depends or Pre-Depends that the set of packages does
// not satisfy. Provides and version constraints are honoured. A dependency spelt as a path, such
// as rpm's and apk's `/bin/sh`, is satisfied when it resolves in the tree under rootPath,
// extracted and synthesised, or always when rootPath is "". This is a report, not a refusal: the
// set is the user's.
func dependencyReport(packages []*Package, rd reader.Reader, rootPath string) ([]string, error) {
	var r *root.Root
	if rootPath != "" {
		var err error
		if r, err = root.Open(rootPath); err != nil {
			return nil, err
		}
		defer r.Close()
	}
	have := map[string]string{}
	for _, p := range packages {
		have[p.Name] = p.Version()
	}
	provides := map[string][]string{} // each provided name's versions, "" for an unversioned one
	for _, p := range packages {
		groups, err := rd.ParseDeps(p.Fields["Provides"])
		if err != nil {
			return nil, err
		}
		for _, alts := range groups {
			for _, d := range alts {
				v := ""
				if d.Op == "=" {
					v = d.Version
				}
				provides[d.Name] = append(provides[d.Name], v)
			}
		}
	}
	sorted := append([]*Package(nil), packages...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var out []string
	for _, p := range sorted {
		for _, field := range deb.DependsFields {
			groups, err := rd.ParseDeps(p.Fields[field])
			if err != nil {
				return nil, err
			}
			for _, alts := range groups {
				ok := false
				for _, d := range alts {
					if strings.HasPrefix(d.Name, "/") && (r == nil || r.Exists(d.Name)) {
						ok = true
					}
				}
				for _, d := range alts {
					if v, had := have[d.Name]; had && rd.Satisfies(v, d.Op, d.Version) {
						ok = true
					}
					if pvs, had := provides[d.Name]; had {
						for _, pv := range pvs {
							if d.Op == "" || (pv != "" && rd.Satisfies(pv, d.Op, d.Version)) {
								ok = true
							}
						}
					}
				}
				if !ok {
					var want []string
					for _, d := range alts {
						w := d.Name
						if d.Op != "" {
							w += fmt.Sprintf(" (%s %s)", d.Op, d.Version)
						}
						want = append(want, w)
					}
					out = append(out, fmt.Sprintf("%s needs %s, not in the set", p.Name, strings.Join(want, " | ")))
				}
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- the inputs (step 5, 6.4)

// writeRecords writes OUT/.exclave/hashes with one pkg record per package file, in canonical form
// (6.4), which the format package writes. A record holds the name, version and architecture from
// the file's control data and the file's BLAKE3-256. `exclave wrap` keeps the records and adds its
// own. A field that is not printable ASCII, which no package format allows, is refused.
func writeRecords(out string, packages []*Package) error {
	records := []format.Record{format.Header(format.Hashes)}
	for _, p := range packages {
		f, err := os.Open(p.Path)
		if err != nil {
			return err
		}
		h := blake3.New(32, nil)
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		row := []string{p.Name, p.Version(), p.Arch(), format.DigestText(h.Sum(nil))}
		fields := make([]format.Field, len(row))
		for i, v := range row {
			for _, c := range v {
				if c < ' ' || c > '~' {
					return refuse("%s: control field %s is not printable ASCII", p.Path, reader.Pyrepr(v))
				}
			}
			fields[i] = format.S(v)
		}
		records = append(records, format.Rec("pkg", fields...))
	}
	return os.WriteFile(filepath.Join(out, format.HashesFile), format.Dump(records, format.Hashes), 0o666)
}
