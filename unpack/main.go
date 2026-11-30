// The unpack command line (DESIGN.md 10.1):
//
//	exclave unpack OUT PKG...      Make the unwrapped exclave OUT from package files: extract,
//	                               synthesise what maintainer scripts would have done, strip the
//	                               volatile directories, record every input in
//	                               OUT/.exclave/hashes, report dependencies the set does not
//	                               satisfy.
//	exclave unpack ldconfig TREE   Write TREE/etc/ld.so.cache as the tree's own ldconfig would,
//	                               for a tree made by hand: the links it makes and removes, then
//	                               the ldconfig and the loader it read and the loader's
//	                               directories.
//
// `exclave wrap OUT` then makes it an exclave. Between the two OUT is a directory, and anything
// may be done to it. Unpack never opens a network connection: the files it is given are its
// inputs, whoever fetched them. A refusal is one line, "unpack: " and the reason.
package unpack

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"exclave/unpack/ldcache"
	"exclave/unpack/reader"
	"exclave/unpack/root"

	"exclave/tool/format"
)

// ldconfigCommand writes the cache of the tree at path as its ldconfig would (10.1).
func ldconfigCommand(path string, log logger) error {
	r, err := root.Open(path)
	if err != nil {
		return err
	}
	defer r.Close()
	ld := ldcache.FindLdconfig(r)
	if ld == "" {
		return refuse("%s holds no static ldconfig under the names the distributions give it", path)
	}
	run, err := ldcache.Write(r, ld, ldcache.Log(log))
	if err != nil {
		return refusing(err)
	}
	if run == nil {
		return refuse("%s: no cache written", path)
	}
	log("ldconfig: " + ld)
	if run.Loader == "" {
		log("loader: none")
	} else {
		log("loader: " + run.Loader)
	}
	log("loader directories: " + strings.Join(run.Table, " "))
	return nil
}

// unpack makes the unwrapped exclave out from package files (10.1).
//
// The packages are extracted, what their maintainer scripts would have made is synthesised, the
// volatile directories are stripped, each package file's hash is recorded, and unmet
// dependencies are logged. On any failure, out is removed. It refuses when out exists, or the
// packages mix formats, architectures or versions of one package.
func unpack(out string, paths []string, log logger) error {
	if _, err := os.Lstat(out); err == nil {
		return refuse("refusing: %s exists; an unpack makes a new directory from the whole set of package "+
			"files, so to add a package, unpack it with the others to a new name", out)
	}
	if len(paths) == 0 {
		return refuse("unpack needs at least one package file")
	}
	formats := map[string]bool{}
	for _, p := range paths {
		formats[packageFormat(p)] = true
	}
	if len(formats) > 1 {
		return refuse("the package files mix formats %s: one format per exclave", pylist(keys(formats)))
	}
	kind := packageFormat(paths[0])
	rd := readers[kind]
	var packages []*Package
	seen := map[string]string{}
	for _, p := range paths {
		fields, scripts, err := rd.Control(p)
		if err != nil {
			return err
		}
		name := fields["Package"]
		if name == "" || fields["Version"] == "" {
			return refuse("%s: no Package or Version in its control file", p)
		}
		if prev, ok := seen[name]; ok {
			return refuse("%s and %s both carry package %s: one version of a package per exclave", prev, p, name)
		}
		seen[name] = p
		packages = append(packages,
			&Package{Name: name, Path: p, Fields: fields, Scripts: scripts, Format: kind, Reader: rd})
	}
	arches := map[string]bool{}
	for _, p := range packages {
		if a := p.Arch(); a != "" && a != "all" {
			arches[a] = true
		}
	}
	if len(arches) > 1 {
		return refuse("the packages mix architectures %s", pylist(keys(arches)))
	}
	// a failed unpack leaves no output behind, whatever failed it: an error, or a panic that
	// unwinds through here
	done, caches := false, false // caches: a note named what exclave caches makes
	defer func() {
		if !done {
			os.RemoveAll(out)
		}
	}()
	if err := os.MkdirAll(filepath.Join(out, format.MetaDir), 0o777); err != nil {
		return err
	}
	rootPath := filepath.Join(out, format.TreeDir)
	err := func() error {
		if err := extract(rootPath, packages, log); err != nil {
			return err
		}
		if err := synthesise(rootPath, packages, log); err != nil {
			return err
		}
		lines, err := notes(packages)
		if err != nil {
			return err
		}
		for _, line := range lines {
			log(line)
			caches = caches || strings.Contains(line, "exclave caches")
		}
		if err := stripVolatile(rootPath); err != nil {
			return err
		}
		// after synthesis, so that a file dependency is asked of the finished tree
		report, err := dependencyReport(packages, rd, rootPath)
		if err != nil {
			return err
		}
		for _, line := range report {
			log("depends: " + line)
		}
		return writeRecords(out, packages)
	}()
	if err != nil {
		return err
	}
	done = true
	next := fmt.Sprintf("exclave wrap %s makes it an exclave", out)
	if caches {
		next += fmt.Sprintf(", and exclave caches %s then makes what the notes above say is not generated", out)
	}
	log(fmt.Sprintf("unpacked %d packages into %s; %s", len(packages), out, next))
	return nil
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// pylist spells strings as Python prints a list of them.
func pylist(items []string) string {
	var quoted []string
	for _, s := range items {
		quoted = append(quoted, reader.Pyrepr(s))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// Main runs the unpack command, `exclave unpack`, with the build's version and the arguments after
// the command's name; returns its exit status.
func Main(version string, args []string) int {
	const usage = "usage: exclave unpack OUT PACKAGE [PACKAGE ...]\n       exclave unpack ldconfig TREE\n"
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Println(usage + "\nunpack " + version + "\n\n" +
			"Make the unwrapped exclave OUT from package files (.deb, .apk or .rpm); exclave wrap OUT then makes " +
			"it an exclave. Or write TREE/etc/ld.so.cache as the tree's own ldconfig would, for a tree made by hand.")
		return 0
	}
	if len(args) < 2 {
		fmt.Fprint(os.Stderr, usage+"unpack: error: OUT and at least one PACKAGE are required\n")
		return 2
	}
	log := func(line string) { fmt.Println(line) }
	// the ldconfig form names a directory that exists, which no OUT may and no PACKAGE is
	if st, err := os.Stat(args[1]); args[0] == "ldconfig" && len(args) == 2 && err == nil && st.IsDir() {
		if err := ldconfigCommand(args[1], log); err != nil {
			fmt.Fprintf(os.Stderr, "unpack: %s\n", err)
			return 1
		}
		return 0
	}
	if err := unpack(args[0], args[1:], log); err != nil {
		fmt.Fprintf(os.Stderr, "unpack: %s\n", err)
		return 1
	}
	return 0
}
