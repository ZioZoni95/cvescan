package scan

// Immagini base usate dai propri Dockerfile: dove compaiono e come cambiarne il tag.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// BaseUse è una riga FROM che usa l'immagine.
type BaseUse struct {
	File    string `json:"file"`
	Line    int    `json:"line"` // da 0
	Ref     string `json:"ref"`  // immagine:tag com'è scritta nel FROM
	Tag     string `json:"tag"`
	Suggest string `json:"suggest"`
}

var (
	fromLine = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)`)
	tagVer   = regexp.MustCompile(`^\d+(?:\.\d+)*`)
	safeTag  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

func splitRef(ref string) (repo, tag string) {
	repo = Repo(ref)
	tag = strings.TrimPrefix(ref[len(repo):], ":")
	if tag == "" {
		tag = "latest"
	}
	return repo, tag
}

// usesImage: le immagini ufficiali (senza "/") valgono anche da un mirror aziendale;
// il tag 1.25 comprende 1.25.x con qualsiasi suffisso.
func usesImage(ref, image string) bool {
	if strings.ContainsAny(ref, "$@") {
		return false
	}
	repo, tag := splitRef(ref)
	wantRepo, wantTag := splitRef(image)
	wantRepo = strings.TrimPrefix(wantRepo, "docker.io/library/")
	if strings.Contains(wantRepo, "/") {
		if repo != wantRepo {
			return false
		}
	} else if path.Base(repo) != wantRepo {
		return false
	}
	v, w := tagVer.FindString(tag), tagVer.FindString(wantTag)
	if v == "" || w == "" {
		return tag == wantTag
	}
	// stesso suffisso non richiesto: golang:1.25 e golang:1.25.7-alpine sono la stessa linea
	return v == w || strings.HasPrefix(v, w+".")
}

// findUses scorre i Dockerfile sotto root (stessi limiti di findProjects).
func findUses(root, image string) []BaseUse {
	out := []BaseUse{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "vendor" ||
				rel == filepath.Join("go", "pkg") || strings.Count(rel, string(filepath.Separator)) >= 6) {
				return filepath.SkipDir
			}
			return nil
		}
		n := d.Name()
		if !d.Type().IsRegular() || !(n == "Dockerfile" || strings.HasPrefix(n, "Dockerfile.") || strings.HasSuffix(n, ".Dockerfile")) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for i, l := range strings.Split(string(b), "\n") {
			if m := fromLine.FindStringSubmatch(l); m != nil && usesImage(m[1], image) {
				_, tag := splitRef(m[1])
				out = append(out, BaseUse{File: p, Line: i, Ref: m[1], Tag: tag, Suggest: tag})
			}
		}
		return nil
	})
	return out
}

// BaseUsers elenca i FROM dei propri Dockerfile che usano l'immagine, con un tag suggerito.
func BaseUsers(image string, r *Result) ([]BaseUse, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	uses := findUses(home, image)
	// solo per golang si sa quale versione serve: quella che corregge la libreria standard
	if repo, _ := splitRef(image); r != nil && path.Base(repo) == "golang" {
		if std := upgradesFor(r).std; std != "" {
			for i := range uses {
				if v := tagVer.FindString(uses[i].Tag); v != "" {
					uses[i].Suggest = std + uses[i].Tag[len(v):]
				}
			}
		}
	}
	return uses, nil
}

// PreviewBase prepara il cambio di tag nelle righe scelte (tag per "file:riga"); Apply scrive.
func PreviewBase(uses []BaseUse, tags map[string]string) (*FixPreview, error) {
	p := &FixPreview{Dir: "/", Changes: []Change{}, Notes: []string{}}
	files := map[string][]string{} // file -> righe modificate
	old := map[string][]byte{}
	for _, u := range uses {
		tag, ok := tags[fmt.Sprintf("%s:%d", u.File, u.Line)]
		if !ok || tag == u.Tag {
			continue
		}
		if !safeTag.MatchString(tag) {
			return nil, fmt.Errorf("tag non valido: %q", tag)
		}
		if files[u.File] == nil {
			b, err := os.ReadFile(u.File)
			if err != nil {
				return nil, err
			}
			old[u.File], files[u.File] = b, strings.Split(string(b), "\n")
		}
		lines := files[u.File]
		if u.Line >= len(lines) || !strings.Contains(lines[u.Line], u.Ref) {
			return nil, fmt.Errorf("%s è cambiato: riapri l'immagine", u.File)
		}
		repo, _ := splitRef(u.Ref)
		lines[u.Line] = strings.Replace(lines[u.Line], u.Ref, repo+":"+tag, 1)
	}
	if len(files) == 0 {
		return nil, errors.New("spunta almeno un progetto e indica un tag diverso da quello attuale")
	}
	names := make([]string, 0, len(files))
	for f := range files {
		names = append(names, f)
	}
	slices.Sort(names)
	for _, f := range names {
		upd := []byte(strings.Join(files[f], "\n"))
		cmd := exec.Command("diff", "-u", "--label", "a"+f, "--label", "b"+f, f, "-")
		cmd.Stdin = bytes.NewReader(upd)
		d, _ := cmd.Output() // esce con 1 se i file differiscono
		p.Changes = append(p.Changes, Change{Path: f, Diff: string(d), old: old[f], new: upd})
	}
	return p, nil
}
