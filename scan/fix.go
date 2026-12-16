package scan

// Correzione automatica: sui sorgenti (anteprima su una copia, poi Apply) oppure patch dell'immagine.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// I nomi arrivano dall'immagine e da OSV e finiscono in righe shell o argomenti: solo caratteri innocui.
var (
	safePkg  = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]*$`)
	safeMod  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/+-]*$`)
	safeVer  = regexp.MustCompile(`^v?[0-9][A-Za-z0-9.+-]*$`)
	safeUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]*$`)
)

type upgrades struct {
	pkgs []string          // pacchetti OS da aggiornare
	std  string            // versione Go richiesta dalla stdlib
	mods map[string]string // modulo -> versione
}

func upgradesFor(r *Result) upgrades {
	u := upgrades{mods: map[string]string{}}
	pk := map[string]bool{}
	for _, v := range r.Vulns {
		if v.Fixed == "" || v.Ignored != nil {
			continue
		}
		switch {
		case isLang(v.Eco): // si aggiornano nel progetto che li contiene, non con apt/apk
		case v.Eco != "Go":
			for _, w := range v.Where {
				if safePkg.MatchString(w) {
					pk[w] = true
				}
			}
		case !safeVer.MatchString(v.Fixed):
		case v.Pkg == "stdlib":
			if u.std == "" || semverLess(u.std, v.Fixed) {
				u.std = v.Fixed
			}
		case safeMod.MatchString(v.Pkg):
			fv := "v" + strings.TrimPrefix(v.Fixed, "v")
			if cur, ok := u.mods[v.Pkg]; !ok || semverLess(cur, fv) {
				u.mods[v.Pkg] = fv
			}
		}
	}
	u.pkgs = sortedKeys(pk)
	return u
}

func upgradeCmd(pm string, pkgs []string) string {
	b := strings.Join(pkgs, " ")
	switch pm {
	case "apt":
		return "RUN apt-get update && apt-get install -y --only-upgrade " + b + " && rm -rf /var/lib/apt/lists/*"
	case "apk":
		return "RUN apk upgrade --no-cache " + b
	}
	return ""
}

const mark = "# cvescan: fix CVE"

var markedRun = regexp.MustCompile(`(?:--only-upgrade|apk upgrade --no-cache) ([^&]+)`)

// markedPkgs legge i pacchetti da una riga scritta da upgradeCmd.
func markedPkgs(line string) []string {
	m := markedRun.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	return slices.DeleteFunc(strings.Fields(m[1]), func(p string) bool { return !safePkg.MatchString(p) })
}

var goFrom = regexp.MustCompile(`(?im)^(\s*FROM\s+(?:--platform=\S+\s+)?(?:[\w.:-]+/)*golang:)(\d+(?:\.\d+){0,2})`)

// fixDockerfile alza FROM golang:X e aggiunge l'upgrade dei pacchetti allo stage finale.
func fixDockerfile(src string, u upgrades, pm string) (string, []string) {
	var notes []string
	if u.std != "" {
		found := false
		src = goFrom.ReplaceAllStringFunc(src, func(m string) string {
			found = true
			g := goFrom.FindStringSubmatch(m)
			// un tag parziale (golang:1.26) segue già l'ultima patch: basta il pull
			want := strings.Split(u.std, ".")
			have := strings.Split(g[2], ".")
			if n := min(len(have), len(want)); !semverLess(strings.Join(have[:n], "."), strings.Join(want[:n], ".")) {
				return m
			}
			return g[1] + u.std
		})
		if !found {
			notes = append(notes, "Nessun FROM golang:<versione> nel Dockerfile: aggiorna a mano la toolchain a Go "+u.std+".")
		}
	}
	if len(u.pkgs) == 0 {
		return src, notes
	}
	if upgradeCmd(pm, u.pkgs) == "" {
		return src, append(notes, "Immagine senza package manager (distroless): i pacchetti OS si correggono con la base aggiornata (build --pull).")
	}
	lines := strings.Split(src, "\n")
	// toglie il blocco precedente ma ne conserva i pacchetti: la nuova scansione non li elenca più
	pkgs := map[string]bool{}
	for _, p := range u.pkgs {
		pkgs[p] = true
	}
	for i := 0; i < len(lines)-1; i++ {
		if strings.TrimSpace(lines[i]) == mark {
			for _, p := range markedPkgs(lines[i+1]) {
				pkgs[p] = true
			}
			lines = slices.Delete(lines, i, i+2)
			i--
		}
	}
	run := upgradeCmd(pm, sortedKeys(pkgs))
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(lines[i])), "FROM ") {
			return strings.Join(slices.Insert(lines, i+1, mark, run), "\n"), notes
		}
	}
	return src, append(notes, "Nessuna istruzione FROM nel Dockerfile.")
}

// Change è un file modificato dall'anteprima.
type Change struct {
	Path string `json:"path"`
	Diff string `json:"diff"`
	old  []byte
	new  []byte
}

type FixPreview struct {
	Dir     string   `json:"dir"`
	Changes []Change `json:"changes"`
	Notes   []string `json:"notes"`
}

func goTool() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "/usr/local/go/bin/go" // avviata dal menu desktop, l'app può non avere go nel PATH
}

func runIn(dir string, log func(string), name string, args ...string) (string, error) {
	log("$ " + filepath.Base(name) + " " + strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=auto")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		tail := errb.String() + out.String()
		if len(tail) > 3000 {
			tail = "…" + tail[len(tail)-3000:]
		}
		return "", fmt.Errorf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args, " "), err, tail)
	}
	return out.String(), nil
}

// copyTree copia il progetto per l'anteprima. shortcut: copia tutto tranne .git e node_modules; i symlink si saltano.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			if rel != "." && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.Create(filepath.Join(dst, rel))
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

func goModDirs(root string) []string {
	var dirs []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && p != root && (d.Name() == "vendor" || d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".")) {
			return filepath.SkipDir
		}
		if err == nil && d.Name() == "go.mod" {
			dirs = append(dirs, filepath.Dir(p))
		}
		return nil
	})
	return dirs
}

var goConflict = regexp.MustCompile(`requires (\S+)@(v\S+), not (\S+)@v\S+`)

// raiseConflicts: le versioni di fix sono minimi. Se un altro aggiornamento ne richiede una più alta, la adotta.
func raiseConflicts(want map[string]string, msg string) bool {
	changed := false
	for _, m := range goConflict.FindAllStringSubmatch(msg, -1) {
		mod, req := m[1], strings.TrimSuffix(m[2], ",")
		if cur, ok := want[mod]; ok && m[3] == mod && cur != req && !semverLess(req, cur) {
			want[mod], changed = req, true
		}
	}
	return changed
}

// fixGoMod aggiorna toolchain e i soli moduli già richiesti da questo go.mod.
func fixGoMod(dir string, u upgrades, log func(string), present map[string]bool) error {
	out, err := runIn(dir, log, goTool(), "mod", "edit", "-json")
	if err != nil {
		return err
	}
	var mod struct {
		Require []struct{ Path, Version string }
	}
	if err := json.Unmarshal([]byte(out), &mod); err != nil {
		return err
	}
	want := map[string]string{}
	for _, r := range mod.Require {
		if v, ok := u.mods[r.Path]; ok {
			present[r.Path] = true
			if semverLess(r.Version, v) {
				want[r.Path] = v
			}
		}
	}
	if u.std == "" && len(want) == 0 {
		return nil
	}
	for try := 0; ; try++ {
		args := []string{"get"}
		if u.std != "" {
			args = append(args, "toolchain@go"+u.std)
		}
		for _, m := range slices.Sorted(maps.Keys(want)) {
			args = append(args, m+"@"+want[m])
		}
		_, err := runIn(dir, log, goTool(), args...)
		if err == nil {
			break
		}
		if try >= 5 || !raiseConflicts(want, err.Error()) {
			return err
		}
		log("Alcuni aggiornamenti richiedono versioni più recenti: riprovo.")
	}
	_, err = runIn(dir, log, goTool(), "mod", "tidy")
	return err
}

// PreviewFix calcola le modifiche su una copia del progetto: i sorgenti non vengono toccati.
func PreviewFix(r *Result, dir string, log func(string)) (*FixPreview, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	u := upgradesFor(r)
	if len(u.pkgs) == 0 && u.std == "" && len(u.mods) == 0 {
		return nil, errors.New("nessuna CVE con una versione corretta: non c'è nulla da applicare")
	}
	mods := goModDirs(dir)
	dockerfile, dfErr := os.ReadFile(filepath.Join(dir, "Dockerfile"))
	if len(mods) == 0 && dfErr != nil {
		return nil, fmt.Errorf("in %s non c'è né un Dockerfile né un go.mod", dir)
	}
	tmp, err := os.MkdirTemp("", "cvescan-fix-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	log("Copio il progetto in una cartella temporanea ...")
	if err := copyTree(dir, tmp); err != nil {
		return nil, err
	}
	p := &FixPreview{Dir: dir, Changes: []Change{}, Notes: []string{}}
	var touched []string
	if u.std != "" || len(u.mods) > 0 {
		present := map[string]bool{}
		for _, m := range mods {
			rel, _ := filepath.Rel(dir, m)
			if _, err := os.Stat(filepath.Join(m, "vendor")); err == nil {
				p.Notes = append(p.Notes, filepath.Join(rel, "vendor")+" presente: dopo l'applicazione esegui `go mod vendor`.")
			}
			if err := fixGoMod(filepath.Join(tmp, rel), u, log, present); err != nil {
				return nil, err
			}
			touched = append(touched, filepath.Join(rel, "go.mod"), filepath.Join(rel, "go.sum"))
		}
		var missing []string
		for m := range u.mods {
			if !present[m] {
				missing = append(missing, m)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			p.Notes = append(p.Notes, "Moduli non presenti nei go.mod di questa cartella (forse binari di terze parti): "+strings.Join(missing, ", "))
		}
		if len(mods) == 0 {
			p.Notes = append(p.Notes, "Nessun go.mod: le CVE dei binari Go vanno corrette nel loro repository.")
		}
	}
	if dfErr == nil {
		fixed, notes := fixDockerfile(string(dockerfile), u, r.Info.PkgManager)
		p.Notes = append(p.Notes, notes...)
		if err := os.WriteFile(filepath.Join(tmp, "Dockerfile"), []byte(fixed), 0o644); err != nil {
			return nil, err
		}
		touched = append(touched, "Dockerfile")
	} else {
		p.Notes = append(p.Notes, "Nessun Dockerfile in questa cartella: non potrò ricostruire l'immagine.")
	}
	for _, rel := range touched {
		old, _ := os.ReadFile(filepath.Join(dir, rel))
		upd, err := os.ReadFile(filepath.Join(tmp, rel))
		if err != nil || bytes.Equal(old, upd) {
			continue
		}
		// diff esce con 1 se i file differiscono: conta solo l'output
		d, _ := exec.Command("diff", "-u", "--label", "a/"+rel, "--label", "b/"+rel, filepath.Join(dir, rel), filepath.Join(tmp, rel)).Output()
		if old == nil {
			d, _ = exec.Command("diff", "-u", "--label", "/dev/null", "--label", "b/"+rel, "/dev/null", filepath.Join(tmp, rel)).Output()
		}
		p.Changes = append(p.Changes, Change{Path: rel, Diff: string(d), old: old, new: upd})
	}
	return p, nil
}

// Apply scrive i file dell'anteprima, solo se nel frattempo nessuno li ha modificati.
func (p *FixPreview) Apply() error {
	for _, c := range p.Changes {
		cur, err := os.ReadFile(filepath.Join(p.Dir, c.Path))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if !bytes.Equal(cur, c.old) {
			return fmt.Errorf("%s è cambiato dopo l'anteprima: ripetila", c.Path)
		}
	}
	for _, c := range p.Changes {
		if err := os.WriteFile(filepath.Join(p.Dir, c.Path), c.new, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// FixedTag è il tag della nuova immagine: l'originale non viene mai sovrascritta.
func FixedTag(image, suffix string) string {
	repo := Repo(image)
	tag := strings.TrimPrefix(image[len(repo):], ":")
	if tag == "" || strings.HasPrefix(tag, "@") {
		tag = "latest"
	}
	return repo + ":" + strings.TrimSuffix(tag, "-"+suffix) + "-" + suffix
}

// Build ricostruisce l'immagine dai sorgenti con le basi aggiornate.
// shortcut: contesto = cartella del progetto, senza build-arg né secret; se servono, ricostruire a mano.
func Build(dir, tag string, log func(string)) error {
	_, err := runIn(dir, log, "docker", "build", "--pull", "-t", tag, ".")
	return err
}

func patchDockerfile(image, user, run string) (string, error) {
	if user == "" || user == "root" || user == "0" {
		return "FROM " + image + "\n" + run + "\n", nil
	}
	if !safeUser.MatchString(user) {
		return "", fmt.Errorf("utente dell'immagine non gestibile: %q", user)
	}
	return "FROM " + image + "\nUSER 0\n" + run + "\nUSER " + user + "\n", nil
}

// PatchImage crea <immagine>-patched aggiornando i pacchetti apt/apk, senza sorgenti.
func PatchImage(r *Result, log func(string)) (string, error) {
	u := upgradesFor(r)
	if len(u.pkgs) == 0 {
		return "", errors.New("nessun pacchetto OS con fix: la patch dell'immagine non corregge i binari Go")
	}
	run := upgradeCmd(r.Info.PkgManager, u.pkgs)
	if run == "" {
		return "", errors.New("immagine senza apt/apk (distroless): va ricostruita da una base aggiornata")
	}
	image := r.Info.Image
	user, err := exec.Command("docker", "image", "inspect", "-f", "{{.Config.User}}", image).Output()
	if err != nil {
		return "", fmt.Errorf("immagine %s non trovata", image)
	}
	df, err := patchDockerfile(image, strings.TrimSpace(string(user)), run)
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "cvescan-patch-") // contesto vuoto
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, "Dockerfile"), []byte(df), 0o644); err != nil {
		return "", err
	}
	tag := FixedTag(image, "patched")
	_, err = runIn(tmp, log, "docker", "build", "--no-cache", "-t", tag, ".")
	return tag, err
}

// Delta confronta due scansioni per ID di vulnerabilità.
type Delta struct {
	Image  string   `json:"image"`
	Before int      `json:"before"`
	After  int      `json:"after"`
	Fixed  []string `json:"fixed"`
	New    []string `json:"new"`

	FixableBefore int            `json:"fixableBefore"`
	FixableAfter  int            `json:"fixableAfter"`
	NewFixable    int            `json:"newFixable"`
	NewByPkg      map[string]int `json:"newByPkg"` // pacchetto -> CVE nuove
}

func Compare(before, after *Result) Delta {
	ids := func(r *Result) map[string]bool {
		m := map[string]bool{}
		for _, v := range r.Vulns {
			m[v.ID] = true
		}
		return m
	}
	a, b := ids(before), ids(after)
	d := Delta{Image: after.Info.Image, Before: len(a), After: len(b), Fixed: []string{}, New: []string{}}
	for _, id := range sortedKeys(a) {
		if !b[id] {
			d.Fixed = append(d.Fixed, id)
		}
	}
	for _, id := range sortedKeys(b) {
		if !a[id] {
			d.New = append(d.New, id)
		}
	}
	d.FixableBefore, d.FixableAfter = before.Stats().Fixable, after.Stats().Fixable
	d.NewByPkg = map[string]int{}
	seen, fixable := map[string]bool{}, map[string]bool{}
	for _, v := range after.Vulns {
		if a[v.ID] {
			continue
		}
		if v.Fixed != "" {
			fixable[v.ID] = true
		}
		if k := v.Pkg + "\x00" + v.ID; !seen[k] {
			seen[k] = true
			d.NewByPkg[v.Pkg]++
		}
	}
	d.NewFixable = len(fixable)
	return d
}
