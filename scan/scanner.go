package scan

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var unsafeChars = regexp.MustCompile(`[^\w.-]+`)

// SafeName rende un nome immagine utilizzabile come nome file.
func SafeName(image string) string { return unsafeChars.ReplaceAllString(image, "_") }

// Scanner è lo stato condiviso da TUI e GUI: scansioni in background (max 2 docker save insieme) e cache su disco.
type Scanner struct {
	mu      sync.Mutex
	images  []string          // immagini locali, nell'ordine di docker images
	ids     map[string]string // immagine -> image ID attuale
	results map[string]*Result
	errs    map[string]error
	status  map[string]string // immagine -> avanzamento, finché la scansione è in corso
	sem     chan struct{}
	cache   string
	ignores []Ignore
}

func NewScanner() *Scanner {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	s := &Scanner{results: map[string]*Result{}, errs: map[string]error{}, status: map[string]string{},
		ids: map[string]string{}, sem: make(chan struct{}, 2), cache: filepath.Join(dir, "cvescan")}
	os.MkdirAll(s.cache, 0o755)
	files, _ := filepath.Glob(filepath.Join(s.cache, "*.json"))
	for _, f := range files {
		var r Result
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &r) == nil && r.Info.Image != "" {
			s.results[r.Info.Image] = &r
		} // cache illeggibile: si ignora, verrà riscritta alla prossima scansione
	}
	s.Refresh()
	return s
}

func (s *Scanner) cachePath(image string) string {
	h := sha1.Sum([]byte(image))
	name := SafeName(image)
	if len(name) > 100 {
		name = name[:100]
	}
	return filepath.Join(s.cache, name+"-"+hex.EncodeToString(h[:4])+".json")
}

// Refresh rilegge l'elenco delle immagini locali (esclusi i tag <none>).
func (s *Scanner) Refresh() error {
	out, dockerErr := exec.Command("docker", "images", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}}\t{{.ID}}").Output()
	ignores, err := loadIgnores()
	if err != nil {
		return fmt.Errorf("elenco CVE accettate illeggibile: %w", err)
	}
	var imgs []string
	ids := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		name, id, ok := strings.Cut(l, "\t")
		if !ok || strings.HasPrefix(name, "<none>") || ids[name] != "" {
			continue
		}
		imgs, ids[name] = append(imgs, name), id
	}
	if HostSupported() {
		imgs, ids[Host] = append(imgs, Host), ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.images, s.ids, s.ignores = imgs, ids, ignores
	return dockerErr
}

// AddImage aggiunge all'elenco un'immagine passata a mano (es. un ID).
func (s *Scanner) AddImage(image string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.ids[image]; !ok {
		s.images = append([]string{image}, s.images...)
		s.ids[image] = ""
	}
}

func (s *Scanner) Images() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.images...)
}

func (s *Scanner) Known(image string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.ids[image]
	return ok
}

// State è la fotografia di un'immagine per la UI.
type State struct {
	Result   *Result
	Err      error
	Status   string // non vuoto mentre la scansione è in corso o in coda
	Scanning bool
	Stale    bool // l'immagine è stata ricostruita dopo la scansione
}

func (s *Scanner) State(image string) State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, scanning := s.status[image]
	r := applyIgnores(s.results[image], s.ignores)
	return State{Result: r, Err: s.errs[image], Status: st, Scanning: scanning,
		Stale: r != nil && (s.ids[image] != "" && r.Info.ImageID != "" && r.Info.ImageID != s.ids[image] || truncated(r) || image == Host && hostChanged(r.Info.Time))}
}

// Counts: totale immagini, scansionate, in corso, obsolete.
func (s *Scanner) Counts() (total, scanned, running, stale int) {
	for _, img := range s.Images() {
		st := s.State(img)
		total++
		if st.Result != nil {
			scanned++
		}
		if st.Scanning {
			running++
		}
		if st.Stale {
			stale++
		}
	}
	return
}

// Start mette in coda la scansione (ignorata se è già in corso).
func (s *Scanner) Start(image string) {
	s.mu.Lock()
	if _, busy := s.status[image]; busy || image == "" {
		s.mu.Unlock()
		return
	}
	s.status[image] = "in coda ..."
	s.mu.Unlock()
	go func() {
		s.sem <- struct{}{}
		defer func() { <-s.sem }()
		set := func(m string) { s.mu.Lock(); s.status[image] = m; s.mu.Unlock() }
		r, err := Scan(image, set)
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.status, image)
		s.store(image, r, err)
	}()
}

// ScanNow scansiona subito e salva: serve per il confronto prima/dopo una correzione.
func (s *Scanner) ScanNow(image string, log func(string)) (*Result, error) {
	r, err := Scan(image, log)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store(image, r, err)
	return r, err
}

// store va chiamata con il lock preso.
func (s *Scanner) store(image string, r *Result, err error) {
	if err != nil {
		s.errs[image] = err
		return
	}
	delete(s.errs, image)
	s.results[image] = r
	if b, err := json.Marshal(r); err == nil {
		os.WriteFile(s.cachePath(image), b, 0o644)
	}
}

// StartAll mette in coda le immagini mai scansionate o obsolete; restituisce quante.
func (s *Scanner) StartAll() int {
	n := 0
	for _, img := range s.Images() {
		if st := s.State(img); !st.Scanning && (st.Result == nil || st.Stale) {
			s.Start(img)
			n++
		}
	}
	return n
}

// Export scrive il JSON e il piano di correzione; base è il percorso senza estensione.
func Export(r *Result, base string) (string, string, error) {
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return "", "", err
	}
	j, p := base+".json", base+"-fix.txt"
	if err := os.WriteFile(j, b, 0o644); err != nil {
		return "", "", err
	}
	return j, p, os.WriteFile(p, []byte(strings.Join(FixPlan(r), "\n")+"\n"), 0o644)
}

// truncated: scansioni salvate prima di seguire le pagine di OSV, con un pacchetto fermo a 1000 risultati.
func truncated(r *Result) bool {
	if r.Info.Paged || len(r.Vulns) < 1000 {
		return false
	}
	n := map[[2]string]int{}
	for _, v := range r.Vulns {
		k := [2]string{v.Pkg, v.Ver}
		if n[k]++; n[k] >= 1000 {
			return true
		}
	}
	return false
}
