// Virtual paths in an exclave's tree, resolved as a chroot would, and the prefixes the visibility
// rule compares them with (DESIGN.md 6.1, 8.1). Paths are spelled as Python's posixpath spells them.

package main

import (
	"os"
	"slices"
	"strings"

	"exclave/tool/format"
)

// pathMax is the launcher's PATH_MAX, which its buffers for a path hold (src/common.h).
// test/tables_test.py holds the two equal. maxLinks is the kernel's MAXSYMLINKS, the links a walk
// follows before ELOOP.
const (
	pathMax  = 4096
	maxLinks = 40
)

// under reports whether v is prefix or lies below it.
func under(v, prefix string) bool {
	p := strings.TrimRight(prefix, "/")
	return v == prefix || strings.HasPrefix(v, p+"/")
}

func underAny(v string, prefixes []string) bool {
	for _, p := range prefixes {
		if under(v, p) {
			return true
		}
	}
	return false
}

func volatilePath(v string) bool { return underAny(v, format.VolatileDirs) }

func longest(v string, prefixes []string) int {
	best := -1
	for _, p := range prefixes {
		if under(v, p) && len(p) > best {
			best = len(p)
		}
	}
	return best
}

// ownership is the prefixes the visibility rule compares a path with (8.1).
type ownership struct {
	own, host []string
}

// hostOwned reports whether the launcher resolves v on the host (8.1). It does under a volatile
// prefix, and where the longest host record covering v is at least as long as the longest own
// prefix covering it. A path covered by neither is the host's.
func hostOwned(v string, o *ownership) bool {
	return volatilePath(v) || longest(v, o.host) >= longest(v, o.own)
}

// treeReal is the file in the tree at root that the virtual path names.
func treeReal(root, vpath string) string { return pathJoin(root, strings.TrimLeft(vpath, "/")) }

// payloadPath is the file a path in the tree stands for: a wrapper's original in .real/ beside it
// when there is one.
func payloadPath(real string) string {
	slash := strings.LastIndexByte(real, '/')
	p := real[:slash+1] + format.RealDir + "/" + real[slash+1:]
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return real
}

func treePayload(root, vpath string) string { return payloadPath(treeReal(root, vpath)) }

// treeResolve resolves every component of vpath inside the tree, following its symlinks, the last
// component's only with followLast. It returns the canonical virtual path, or "" when a component
// is missing or the links loop (the kernel's 40). links, when given, gains every link met on the
// way.
func treeResolve(root, vpath string, followLast bool, links *[]string) string {
	cur, rest, pos, hops := "", vpath, 0, 0
	for {
		for pos < len(rest) && rest[pos] == '/' {
			pos++
		}
		if pos == len(rest) {
			if cur == "" {
				return "/"
			}
			return cur
		}
		comp := rest[pos:]
		k := strings.IndexByte(comp, '/')
		if k < 0 {
			k = len(comp)
		}
		comp = comp[:k]
		keep := len(cur)
		pos += k
		if comp == "." {
			continue
		}
		if comp == ".." {
			cur = cur[:max(strings.LastIndexByte(cur, '/'), 0)]
			continue
		}
		cur += "/" + comp
		st, err := lstat(treeReal(root, cur))
		there := err == nil
		for pos < len(rest) && rest[pos] == '/' {
			pos++
		}
		if !there {
			return ""
		}
		if isLnk(&st) && (pos < len(rest) || followLast) {
			target, err := os.Readlink(treeReal(root, cur))
			hops++
			if err != nil || hops > maxLinks {
				return ""
			}
			if links != nil {
				*links = append(*links, cur)
			}
			rest = target + "/" + rest[pos:]
			pos = 0
			if strings.HasPrefix(target, "/") {
				cur = ""
			} else {
				cur = cur[:keep]
			}
		}
	}
}

// treeRealDir is the directory d as the tree resolves it, as a chroot would. A component the tree
// lacks is taken as a directory to be made. The result is where an identity file's copy goes and
// where the launcher looks for it (src/world.c tree_real_of). The directory has no place, and the
// second result says why, when:
//
//   - a component on the way is a file;
//   - the links on the way loop or cannot be read;
//   - the path is too long;
//   - it resolves under a volatile directory, which is the host's whatever the tree holds there
//     (8.1).
func treeRealDir(root, d string) (string, string) {
	cur, rest, hops := "", d, 0
	for {
		rest = strings.TrimLeft(rest, "/")
		if rest == "" {
			if cur == "" {
				cur = "/"
			}
			if volatilePath(cur) {
				return "", "its directory resolves under a volatile directory, which is the host's"
			}
			return cur, ""
		}
		comp, after, _ := strings.Cut(rest, "/")
		rest = after
		switch comp {
		case ".":
			continue
		case "..":
			cur = cur[:max(strings.LastIndexByte(cur, '/'), 0)]
			continue
		}
		keep := cur
		cur += "/" + comp
		if len(root)+len(cur)+1 >= pathMax {
			return "", "the path is too long"
		}
		st, err := lstat(treeReal(root, cur))
		switch {
		case err != nil || isDirM(&st):
			continue
		case !isLnk(&st):
			return "", "a file is on the way to its directory"
		}
		target, err := os.Readlink(treeReal(root, cur))
		hops++
		if err != nil || hops > maxLinks {
			return "", "the links on the way to its directory loop or cannot be read"
		}
		if len(target)+1+len(rest)+1 >= 2*pathMax { // the launcher's two PATH_MAX buffers
			return "", "the path is too long"
		}
		rest = target + "/" + rest
		if strings.HasPrefix(target, "/") {
			cur = ""
		} else {
			cur = keep
		}
	}
}

// ---------------------------------------------------------------- the manifest and ownership (6.2, 8.1)

// manifestOf is the exclave's manifest's records, none when it has no manifest.
func manifestOf(ex string) []format.Record {
	p := pathJoin(ex, format.ManifestFile)
	if _, err := os.Stat(p); err != nil {
		return nil
	}
	rs, err := format.Parse(readFile(p), format.Manifest)
	if err != nil {
		failGrammar(err)
	}
	return rs
}

func valuesOf(rs []format.Record, key string) []string {
	var out []string
	for _, r := range rs {
		if r.Key == key {
			out = append(out, r.F[0].V)
		}
	}
	return out
}

func dataPrefixes(ex string) []string { return valuesOf(manifestOf(ex), "data") }

// ownedTop lists the tree's top-level entries the exclave owns by 8.1 rule 1, as the launcher reads
// them: all but the empty directories. A volatile directory is never one, since it is the host's
// whatever the tree ships there (rule 3).
func ownedTop(ex string) []string {
	root := pathJoin(ex, format.TreeDir)
	e, err := listDir(root)
	if err != nil {
		failErrno(root, err)
	}
	var out []string
	for i := range e {
		if slices.Contains(format.VolatileDirs, "/"+e[i].name) {
			continue
		}
		empty := false
		if !isLnk(&e[i].st) && e[i].isDir {
			sub, err := listDir(pathJoin(root, e[i].name))
			empty = err == nil && len(sub) == 0 // one that cannot be listed is not empty
		}
		if !empty {
			out = append(out, "/"+e[i].name)
		}
	}
	return out
}

// identityDirs are the identity directories (8.1.5, 8.4), the host's by default as the identity
// files are. They are the two trust directories and SSSD's state, where its lookup module finds
// the daemon (13 item 17). An own record naming one exactly removes it. The launcher drops one this
// host lacks, as the model of it here does. An identity file this host lacks inside one it has is
// the exclave's.
var identityDirs = []string{"/etc/ssl/certs", "/etc/pki/tls/certs", "/var/lib/sss"}

// ownershipOf fills own with the manifest's own records, rule 1's top-level names and the identity
// files this host lacks inside an identity directory it has. It fills host with the manifest's
// host records and the identity directories this host has.
func ownershipOf(ex string) *ownership {
	m := manifestOf(ex)
	o := &ownership{own: valuesOf(m, "own"), host: valuesOf(m, "host")}
	var dirs []string
	for _, d := range identityDirs {
		if !slices.Contains(o.own, d) && isDir(d) {
			o.host = append(o.host, d)
			dirs = append(dirs, d)
		}
	}
	for _, f := range identityFiles {
		if _, err := os.Stat(f); slices.Contains(o.own, f) || err == nil {
			continue
		}
		for _, d := range dirs {
			if strings.HasPrefix(f, d+"/") {
				o.own = append(o.own, f)
				break
			}
		}
	}
	o.own = append(o.own, ownedTop(ex)...)
	return o
}

// ---------------------------------------------------------------- path spelling, as Python's posixpath

func normpath(p string) string {
	if p == "" {
		return "."
	}
	slashes := 0
	if strings.HasPrefix(p, "/") {
		slashes = 1
		if strings.HasPrefix(p, "//") && !strings.HasPrefix(p, "///") {
			slashes = 2
		}
	}
	var comps []string
	for part := range strings.SplitSeq(p, "/") {
		if part == "" || part == "." {
			continue
		}
		if part != ".." || (slashes == 0 && len(comps) == 0) || (len(comps) > 0 && comps[len(comps)-1] == "..") {
			comps = append(comps, part)
		} else if len(comps) > 0 {
			comps = comps[:len(comps)-1]
		}
	}
	out := "//"[:slashes] + strings.Join(comps, "/")
	if out == "" {
		return "."
	}
	return out
}

func dirnameOf(p string) string {
	n := strings.LastIndexByte(p, '/') + 1
	k := n
	for k > 0 && p[k-1] == '/' {
		k--
	}
	if k > 0 { // trailing slashes go, unless the head is all slashes
		n = k
	}
	return p[:n]
}

func basenameOf(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// relpath is path relative to base, both made normal as Python's relpath does.
func relpath(p, base string) string {
	split := func(s string) []string {
		return slices.DeleteFunc(strings.Split(normpath(s), "/"), func(c string) bool { return c == "" })
	}
	pa, pb := split(p), split(base)
	i := 0
	for i < len(pa) && i < len(pb) && pa[i] == pb[i] {
		i++
	}
	var parts []string
	for range pb[i:] {
		parts = append(parts, "..")
	}
	parts = append(parts, pa[i:]...)
	if len(parts) == 0 {
		return "."
	}
	return strings.Join(parts, "/")
}
