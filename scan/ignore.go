package scan

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Ignore è una CVE accettata: esclusa da conteggi e piano di correzione, ma sempre visibile.
type Ignore struct {
	ID     string `json:"id"`
	Repo   string `json:"repo,omitempty"` // repository dell'immagine, senza tag; vuoto = tutte le immagini
	Reason string `json:"reason"`
	Until  string `json:"until,omitempty"` // AAAA-MM-GG, ultimo giorno di validità; vuoto = senza scadenza
	Added  string `json:"added"`
}

// Repo toglie tag e digest: l'accettazione vale anche per le build successive.
func Repo(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		return image[:i]
	}
	return image
}

func ignorePath() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "cvescan", "ignore.json"), err
}

func loadIgnores() ([]Ignore, error) {
	p, err := ignorePath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l []Ignore
	return l, json.Unmarshal(b, &l)
}

func (i Ignore) matches(image string, v Vuln, today string) bool {
	if (i.Repo != "" && i.Repo != Repo(image)) || (i.Until != "" && i.Until < today) {
		return false
	}
	if i.ID == v.ID || slices.Contains(v.Aliases, i.ID) {
		return true
	}
	// "tutte le immagini": DEBIAN-CVE-x, ALPINE-CVE-x e CVE-x sono la stessa vulnerabilità
	cve := cveID.FindString(i.ID)
	return i.Repo == "" && cve != "" && (cveID.FindString(v.ID) == cve || slices.Contains(v.Aliases, cve))
}

// applyIgnores restituisce r, o una copia con Ignored valorizzato se almeno una riga è accettata.
func applyIgnores(r *Result, list []Ignore) *Result {
	if r == nil || len(list) == 0 {
		return r
	}
	today := time.Now().Format("2006-01-02")
	var out *Result
	for n, v := range r.Vulns {
		for _, ig := range list {
			if ig.matches(r.Info.Image, v, today) {
				if out == nil {
					c := *r
					c.Vulns, out = slices.Clone(r.Vulns), &c
				}
				out.Vulns[n].Ignored = &ig
				break
			}
		}
	}
	if out == nil {
		return r
	}
	return out
}

// editIgnores rilegge il file prima di riscriverlo; se è illeggibile non lo sovrascrive.
func (s *Scanner) editIgnores(edit func([]Ignore) []Ignore) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := loadIgnores()
	if err != nil {
		return err
	}
	l = edit(l)
	p, err := ignorePath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(p+".tmp", b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return err
	}
	s.ignores = l
	return nil
}

func (s *Scanner) Accept(ig Ignore) error {
	ig.Reason = strings.TrimSpace(ig.Reason)
	if ig.ID == "" || ig.Reason == "" {
		return errors.New("servono CVE e motivo")
	}
	if ig.Until != "" {
		if _, err := time.Parse("2006-01-02", ig.Until); err != nil {
			return errors.New("scadenza non valida (AAAA-MM-GG)")
		}
	}
	ig.Added = time.Now().Format("2006-01-02")
	return s.editIgnores(func(l []Ignore) []Ignore {
		l = slices.DeleteFunc(l, func(o Ignore) bool { return o.ID == ig.ID && o.Repo == ig.Repo })
		return append(l, ig)
	})
}

func (s *Scanner) Unaccept(id, repo string) error {
	return s.editIgnores(func(l []Ignore) []Ignore {
		return slices.DeleteFunc(l, func(o Ignore) bool { return o.ID == id && o.Repo == repo })
	})
}

// WithIgnores applica le CVE accettate a un risultato ottenuto fuori dallo Scanner (output JSON).
func WithIgnores(r *Result) (*Result, error) {
	l, err := loadIgnores()
	return applyIgnores(r, l), err
}
