package scan

// Il software del PC installato fuori da apt: pacchetti Python e npm e binari Go in home, /usr/local e /opt.

import (
	"bufio"
	"debug/buildinfo"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// langPkg: un pacchetto npm o PyPI trovato su disco; Where è il progetto o ambiente che lo contiene.
type langPkg struct{ Eco, Name, Version, Where string }

// isLang: pacchetti di un linguaggio, che apt non sa aggiornare.
func isLang(eco string) bool { return eco == "npm" || eco == "PyPI" }

var (
	// nomi e versioni finiscono nel piano che si incolla in shell: tutto il resto si scarta
	safeName = regexp.MustCompile(`^(@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
	safeLang = regexp.MustCompile(`^[0-9][a-zA-Z0-9_.+!-]*$`)
	pySep    = regexp.MustCompile(`[-_.]+`)
)

// pyName: nome normalizzato secondo PEP 503, come lo indicizza OSV.
func pyName(n string) string { return strings.ToLower(pySep.ReplaceAllString(n, "-")) }

// hostApps aggiunge a files ciò che trova nelle cartelle dell'utente.
// shortcut: niente jar, gem, crate e contenuto degli snap; segue anche eventuali dischi montati in quelle cartelle.
func hostApps(files map[string]any) {
	home, _ := os.UserHomeDir()
	skip := map[string]bool{}
	// cache, cestino, download e sorgenti scaricati non sono software installato
	// shortcut: ciò che si esegue direttamente dalla cartella dei download non viene controllato
	for _, d := range []string{".cache", "go/pkg", ".local/share/Trash", ".local/share/docker", "snap", downloadDir(home)} {
		skip[filepath.Join(hostRoot, home, d)] = true
	}
	for _, root := range []string{home, "usr/local", "opt"} {
		if root == "" {
			continue
		}
		filepath.WalkDir(filepath.Join(hostRoot, root), func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil: // cartella non leggibile: si salta
				return nil
			case d.IsDir():
				if skip[p] || d.Name() == ".git" || strings.ContainsAny(p, "\r\n") || brokenVenv(p) {
					return filepath.SkipDir
				}
			case !d.Type().IsRegular():
			case d.Name() == "package.json":
				if l := npmPackage(p); l != nil {
					files[p] = l
				}
			case d.Name() == "METADATA" && strings.HasSuffix(filepath.Dir(p), ".dist-info"),
				d.Name() == "PKG-INFO" && strings.HasSuffix(filepath.Dir(p), ".egg-info"),
				strings.HasSuffix(d.Name(), ".egg-info"):
				if l := pyPackage(p); l != nil {
					files[p] = l
				}
			default:
				if i, err := d.Info(); err == nil && i.Mode()&0o111 != 0 && i.Size() > 1_000_000 {
					if bi, err := buildinfo.ReadFile(p); err == nil {
						files[p] = goBin(bi)
					}
				}
			}
			return nil
		})
	}
}

// downloadDir: la cartella dei download rispetto alla home; il nome dipende dalla lingua (Scaricati, Downloads...).
func downloadDir(home string) string {
	b, _ := os.ReadFile(filepath.Join(hostRoot, home, ".config/user-dirs.dirs"))
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, `XDG_DOWNLOAD_DIR="$HOME/`); ok {
			if d := strings.Trim(v, `"/`); d != "" { // vuota = coincide con la home: non va saltata
				return d
			}
		}
	}
	return "Downloads"
}

// brokenVenv: un ambiente Python copiato da un altro PC, il cui interprete non esiste: non è utilizzabile.
func brokenVenv(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "pyvenv.cfg")); err != nil {
		return false
	}
	f, err := os.Open(filepath.Join(dir, "bin/pip"))
	if err != nil {
		return false // senza pip (es. uv) non si può dire: si controlla
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	if !s.Scan() {
		return false
	}
	interp, ok := strings.CutPrefix(s.Text(), "#!")
	if !ok || !filepath.IsAbs(interp) {
		return false
	}
	_, err = os.Stat(filepath.Join(hostRoot, interp))
	return os.IsNotExist(err)
}

// npmPackage: solo i package.json di pacchetti installati, cioè node_modules/<nome> o node_modules/@ambito/<nome>.
func npmPackage(p string) *langPkg {
	dir := filepath.Dir(p)
	parent := filepath.Dir(dir)
	if strings.HasPrefix(filepath.Base(parent), "@") {
		parent = filepath.Dir(parent)
	}
	if filepath.Base(parent) != "node_modules" {
		return nil
	}
	var j struct{ Name, Version string }
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &j) != nil || !safeName.MatchString(j.Name) || !safeLang.MatchString(j.Version) {
		return nil
	}
	project, _, _ := strings.Cut(p, "/node_modules/")
	return &langPkg{"npm", j.Name, j.Version, project}
}

func pyPackage(p string) *langPkg {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var name, ver string
	// solo le intestazioni: dopo la prima riga vuota c'è la descrizione
	for s := bufio.NewScanner(f); s.Scan() && s.Text() != "" && (name == "" || ver == ""); {
		if v, ok := strings.CutPrefix(s.Text(), "Name: "); ok {
			name = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(s.Text(), "Version: "); ok {
			ver = strings.TrimSpace(v)
		}
	}
	if !safeName.MatchString(name) || !safeLang.MatchString(ver) {
		return nil
	}
	dir := filepath.Dir(p)
	if d, _, ok := strings.Cut(p, "/lib/python"); ok { // l'ambiente virtuale, non il singolo pacchetto
		dir = d
	}
	return &langPkg{"PyPI", pyName(name), ver, dir}
}
