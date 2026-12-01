package scan

// Cartella di progetto di un'immagine: quella già usata, altrimenti per nome sotto la home.

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func projectsFile() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "cvescan", "projects.json"), err
}

func savedProjects() map[string]string {
	m := map[string]string{}
	if f, err := projectsFile(); err == nil {
		if b, err := os.ReadFile(f); err == nil {
			json.Unmarshal(b, &m) // file rovinato: si perde solo il suggerimento
		}
	}
	return m
}

// RememberProject associa il repository dell'immagine (senza tag) alla cartella usata.
func RememberProject(image, dir string) error {
	f, err := projectsFile()
	if err != nil {
		return err
	}
	m := savedProjects()
	m[Repo(image)] = dir
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		return err
	}
	return os.WriteFile(f, b, 0o644)
}

var plain = strings.NewReplacer("-", "", "_", "", ".", "")

func sameName(a, b string) bool {
	return plain.Replace(strings.ToLower(a)) == plain.Replace(strings.ToLower(b))
}

// moduleName è l'ultimo elemento del path in go.mod, senza il suffisso /vN.
func moduleName(gomod string) string {
	b, err := os.ReadFile(gomod)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if m, ok := strings.CutPrefix(strings.TrimSpace(l), "module "); ok {
			m = strings.TrimSpace(m)
			if base := path.Base(m); len(base) > 1 && base[0] == 'v' && strings.Trim(base[1:], "0123456789") == "" {
				m = path.Dir(m)
			}
			return path.Base(m)
		}
	}
	return ""
}

// walkFiles visita i file sotto root fino a 6 livelli, saltando cartelle nascoste, dipendenze e cache.
func walkFiles(root string, visit func(string, fs.DirEntry)) {
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // cartelle non leggibili: si saltano
		}
		if !d.IsDir() {
			visit(p, d)
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		// go/pkg è la cache dei moduli: copie di terzi, non progetti tuoi
		if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "vendor" ||
			rel == filepath.Join("go", "pkg") || strings.Count(rel, string(filepath.Separator)) >= 6) {
			return filepath.SkipDir
		}
		return nil
	})
}

// findProjects cerca cartelle con Dockerfile o go.mod chiamate come l'immagine (nome esatto).
func findProjects(root, image string) []string {
	name := path.Base(Repo(image))
	found := map[string]time.Time{}
	walkFiles(root, func(p string, d fs.DirEntry) {
		if d.Name() != "Dockerfile" && d.Name() != "go.mod" {
			return
		}
		dir := filepath.Dir(p)
		if sameName(filepath.Base(dir), name) || (d.Name() == "go.mod" && sameName(moduleName(p), name)) {
			if i, err := d.Info(); err == nil && i.ModTime().After(found[dir]) {
				found[dir] = i.ModTime()
			}
		}
	})
	out := make([]string, 0, len(found))
	for dir := range found {
		out = append(out, dir)
	}
	sort.Slice(out, func(i, j int) bool { return found[out[i]].After(found[out[j]]) }) // la più recente per prima
	return out
}

// ProjectDirs suggerisce le cartelle per l'immagine; la prima è la migliore.
func ProjectDirs(image string) []string {
	var out []string
	if dir := savedProjects()[Repo(image)]; dir != "" {
		if _, err := os.Stat(dir); err == nil {
			out = append(out, dir)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return out
	}
	for _, d := range findProjects(home, image) {
		if len(out) == 0 || d != out[0] {
			out = append(out, d)
		}
	}
	return out
}
