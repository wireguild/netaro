//go:build ignore

// Run go run tests/verify-sources.go DIR to check an unpacked source kit
// without executing any scripts from the kit.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
func check(ok bool, label string) {
	if !ok {
		log.Fatal("Source verification failed: ", label)
	}
}
func load[T any](root fs.FS, name string) T {
	var value T
	if err := json.Unmarshal(must(fs.ReadFile(root, name)), &value); err != nil {
		log.Fatal(name, ": ", err)
	}
	return value
}
func checksum(root fs.FS, name string) string {
	f := must(root.Open(name))
	defer f.Close()
	h := sha256.New()
	must(io.Copy(h, f))
	return fmt.Sprintf("%x", h.Sum(nil))
}
func verifyFiles(root fs.FS) {
	files := map[string]bool{}
	err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			check(d.Type().IsRegular(), name)
			files[name] = true
		}
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	delete(files, "SHA256SUMS")
	for line := range strings.Lines(string(must(fs.ReadFile(root, "SHA256SUMS")))) {
		hash, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		check(ok && files[name] && checksum(root, name) == hash, line)
		delete(files, name)
	}
	check(len(files) == 0, "unlisted files")
}

type image struct{ Arch, Index, Config string }

func verifyImages(images map[string]image) {
	expected := map[image]bool{}
	for arch, pins := range domain.ReleaseImages {
		for _, p := range pins {
			expected[image{arch, p.Index, p.Config}] = true
		}
	}
	check(len(expected) > 0, "image pins")
	for name, img := range images {
		check(expected[img], name)
		delete(expected, img)
	}
	check(len(expected) == 0, "missing images")
}

type recipe struct{ origin, commit string }
type pair [2]string

func verifyRecipe(root fs.FS, r recipe, external map[pair]bool) {
	file := must(root.Open("aports/" + r.origin + "-" + r.commit + ".tar.gz"))
	defer file.Close()
	gz := must(gzip.NewReader(file))
	defer gz.Close()
	archive := tar.NewReader(gz)
	local := map[string][]byte{}
	var script string
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Fatal(err)
		}
		if !header.FileInfo().Mode().IsRegular() {
			continue
		}
		local[header.Name] = must(io.ReadAll(archive))
		if strings.HasSuffix(header.Name, "/"+r.origin+"/APKBUILD") {
			check(script == "" && strings.Contains(header.Name, r.commit), header.Name)
			script = header.Name
		}
	}
	check(script != "", r.origin)
	section := regexp.MustCompile(`(?m)^sha512sums="([^"]*)"`).FindSubmatch(local[script])
	if section == nil {
		check(r.origin == "alpine-base" || r.origin == "krb5-conf", script)
		return
	}
	for line := range strings.Lines(strings.TrimSpace(string(section[1]))) {
		fields := strings.Fields(line)
		check(len(fields) == 2, line)
		sum, name := fields[0], fields[1]
		data, ok := local[strings.TrimSuffix(script, "APKBUILD")+name]
		if !ok {
			external[pair{sum, name}] = true
			data = must(fs.ReadFile(root, "distfiles/"+name))
		}
		check(fmt.Sprintf("%x", sha512.Sum512(data)) == sum, name)
	}
}
func verifyAlpine(root fs.FS, images map[string]image) {
	inventory := load[map[string][]map[string]string](root, "alpine.json")
	check(len(inventory) == len(images), "Alpine image list")
	recipes := map[recipe]bool{}
	for name := range images {
		packages := inventory[name]
		db := must(fs.ReadFile(root, "metadata/"+strings.ReplaceAll(name, ":", "-")+".apkdb"))
		blocks := strings.Split(strings.TrimSpace(string(db)), "\n\n")
		check(len(blocks) == len(packages), name)
		for i, block := range blocks {
			row := map[string]string{}
			for _, line := range strings.Split(block, "\n") {
				if len(line) >= 2 && line[1] == ':' && strings.Contains("PVocLUA", line[:1]) {
					row[line[:1]] = line[2:]
				}
			}
			check(maps.Equal(row, packages[i]) && row["o"] != "" && row["c"] != "", name)
			recipes[recipe{row["o"], row["c"]}] = true
		}
	}
	external := map[pair]bool{}
	for r := range recipes {
		verifyRecipe(root, r, external)
	}
	expected := slices.SortedFunc(maps.Keys(external), func(a, b pair) int { return slices.Compare(a[:], b[:]) })
	check(slices.Equal(expected, load[[]pair](root, "distfiles.json")), "distfile inventory")
	fmt.Printf("%d Alpine recipes, %d upstream files\n", len(recipes), len(external))
}

func moduleSum(root *os.Root, name string) string {
	f := must(root.Open(name))
	defer f.Close()
	z := must(zip.NewReader(f, must(f.Stat()).Size()))
	slices.SortFunc(z.File, func(a, b *zip.File) int { return strings.Compare(a.Name, b.Name) })
	h := sha256.New()
	for _, entry := range z.File {
		reader := must(entry.Open())
		digest := sha256.New()
		must(io.Copy(digest, reader))
		reader.Close()
		fmt.Fprintf(h, "%x  %s\n", digest.Sum(nil), entry.Name)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil))
}
func verifyModules(root *os.Root) {
	type dependency struct{ binary, path, version, sum string }
	required := map[dependency]bool{}
	for _, name := range must(fs.Glob(root.FS(), "metadata/*.info")) {
		for line := range strings.Lines(string(must(root.ReadFile(name)))) {
			if !strings.HasPrefix(line, "\tdep\t") {
				continue
			}
			parts := strings.Fields(line)
			check(len(parts) == 4, line)
			required[dependency{strings.TrimSuffix(path.Base(name), ".info"), parts[1], parts[2], parts[3]}] = true
		}
	}
	modules := load[[]struct {
		Path, Version, File, Sum string
		Used                     []string
	}](root.FS(), "modules.json")
	for _, m := range modules {
		check(moduleSum(root, m.File) == m.Sum, m.Path)
		notices := "notices/" + strings.TrimSuffix(path.Base(m.File), path.Ext(m.File))
		check(len(must(fs.ReadDir(root.FS(), notices))) > 0, m.Path)
		for _, binary := range m.Used {
			d := dependency{binary, m.Path, m.Version, m.Sum}
			check(required[d], m.Path)
			delete(required, d)
		}
	}
	check(len(required) == 0, "missing modules")
	fmt.Printf("%d Go modules\n", len(modules))
}
func main() {
	check(len(os.Args) == 2, "expected source kit directory")
	root := must(os.OpenRoot(os.Args[1]))
	defer root.Close()
	verifyFiles(root.FS())
	images := load[map[string]image](root.FS(), "images.json")
	verifyImages(images)
	verifyAlpine(root.FS(), images)
	verifyModules(root)
	fmt.Printf("%d images verified against release.go\n", len(images))
}
