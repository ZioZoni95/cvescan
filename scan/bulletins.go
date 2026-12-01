package scan

// Bollettini del cve_bot: si esegue il codice del bot (stesse fonti, parser e filtri), senza inviare nulla.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type Product struct {
	Name     string   `json:"name"`
	Affected []string `json:"affected"`
	Fixed    []string `json:"fixed"`
}

type Bulletin struct {
	Source   string    `json:"source"` // ACN | NVD
	Title    string    `json:"title"`
	Summary  string    `json:"summary"`
	URL      string    `json:"url"`
	Date     string    `json:"date"`
	Sev      string    `json:"sev"`
	Score    float64   `json:"score"`
	Section  string    `json:"section"`
	Impact   string    `json:"impact"`
	PoC      bool      `json:"poc"`
	CVEs     []string  `json:"cves"`
	Products []Product `json:"products"`
}

const botScript = `
import json, sys
from cve_bot.config import Config
from cve_bot.bot import collect, default_fetchers
from cve_bot.filters import passes
from cve_bot.categories import classify

cfg = Config.from_env()
SEV = {"CRITICA": "CRITICAL", "ALTA": "HIGH", "MEDIA": "MEDIUM", "BASSA": "LOW"}
failed = []
def guard(fetch):
    def run():
        try:
            return fetch()
        except Exception as e:
            failed.append(str(e))
            raise
    return run

fetchers = default_fetchers(cfg)
out = []
for i in collect([guard(f) for f in fetchers]):
    if not passes(i, cfg) or (i.source == "NVD" and i.cvss is None and cfg.min_cvss > 0):
        continue
    section = classify(i)[0]
    if cfg.sections and section.lower() not in cfg.sections:
        continue
    sev = i.severity.strip().upper()
    sev = SEV.get(sev, sev)
    if sev not in SEV.values():
        s = i.cvss
        sev = "UNKNOWN" if s is None else "CRITICAL" if s >= 9 else "HIGH" if s >= 7 else "MEDIUM" if s >= 4 else "LOW"
    out.append({"source": "ACN" if i.guid else "NVD", "title": i.title or i.cve_id, "summary": i.summary,
        "url": i.url, "date": i.published.strftime("%Y-%m-%d") if i.published else "", "sev": sev,
        "score": i.cvss or 0, "section": section, "impact": i.impact, "poc": i.poc,
        "cves": i.cves or [i.cve_id], "products": [{"name": n, "affected": a, "fixed": f} for n, a, f in i.products]})
json.dump({"items": out, "failed": failed}, sys.stdout)
`

func botDirFile() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "cvescan", "bot_dir"), err
}

// BotDir è la cartella del cve_bot scelta dall'utente ("" se non impostata).
func BotDir() string {
	f, err := botDirFile()
	if err != nil {
		return ""
	}
	b, _ := os.ReadFile(f)
	return strings.TrimSpace(string(b))
}

func SetBotDir(dir string) error {
	// il pacchetto viene importato per nome: la cartella deve chiamarsi cve_bot
	if _, err := os.Stat(filepath.Join(dir, "bot.py")); err != nil || filepath.Base(dir) != "cve_bot" {
		return errors.New("scegli la cartella cve_bot (quella che contiene bot.py)")
	}
	f, err := botDirFile()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		return err
	}
	return os.WriteFile(f, []byte(dir+"\n"), 0o644)
}

type Feed struct {
	Items   []Bulletin `json:"items"`
	Updated string     `json:"updated"`
}

// l'estensione non è .json: lo Scanner legge i *.json della cartella come scansioni
func (s *Scanner) feedPath() string { return filepath.Join(s.cache, "bulletins.feed") }

// CachedFeed restituisce l'ultimo scaricamento e la sua età.
func (s *Scanner) CachedFeed() (Feed, time.Duration, error) {
	f := Feed{Items: []Bulletin{}}
	st, err := os.Stat(s.feedPath())
	if errors.Is(err, fs.ErrNotExist) {
		return f, 1<<62 - 1, nil
	}
	if err != nil {
		return f, 0, err
	}
	b, err := os.ReadFile(s.feedPath())
	if err != nil || json.Unmarshal(b, &f.Items) != nil {
		return Feed{Items: []Bulletin{}}, 1<<62 - 1, err
	}
	f.Updated = st.ModTime().Format("2006-01-02 15:04:05")
	return f, time.Since(st.ModTime()), nil
}

// FetchBulletins interroga le fonti del bot (può richiedere qualche minuto senza chiave NVD).
func (s *Scanner) FetchBulletins() error {
	dir := BotDir()
	if dir == "" {
		return errors.New("cartella del cve_bot non impostata")
	}
	python := filepath.Join(dir, ".venv", "bin", "python")
	if _, err := os.Stat(python); err != nil {
		python = "python3"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-c", botScript)
	cmd.Dir = filepath.Dir(dir)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		lines := strings.Split(strings.TrimSpace(errb.String()), "\n")
		return fmt.Errorf("cve_bot: %v: %s", err, lines[len(lines)-1])
	}
	var res struct {
		Items  []Bulletin `json:"items"`
		Failed []string   `json:"failed"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		return fmt.Errorf("cve_bot: risposta non valida: %w", err)
	}
	if len(res.Failed) > 0 {
		if _, err := os.Stat(s.feedPath()); err == nil {
			return fmt.Errorf("fonte non raggiungibile, tengo i bollettini precedenti: %s", strings.Join(res.Failed, "; "))
		}
	}
	b, err := json.Marshal(res.Items)
	if err != nil {
		return err
	}
	old, _, oldErr := s.CachedFeed()
	_, statErr := os.Stat(s.feedPath())
	// rinomina: l'app e il timer possono scaricare insieme, nessuno deve leggere un file a metà
	tmp := fmt.Sprintf("%s.%d", s.feedPath(), os.Getpid())
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.feedPath()); err != nil {
		return err
	}
	// al primo scaricamento tutto è "nuovo": non si avvisa
	if statErr == nil && oldErr == nil {
		if fresh, mine := newBulletins(old.Items, res.Items, s.LocalCVEs()); len(fresh) > 0 {
			if err := notifySend(notification(fresh, mine)); err != nil {
				fmt.Fprintln(os.Stderr, "cvescan: notifica non mostrata:", err)
			}
		}
	}
	if len(res.Failed) > 0 {
		return fmt.Errorf("fonte non raggiungibile, elenco parziale: %s", strings.Join(res.Failed, "; "))
	}
	return nil
}

var cveID = regexp.MustCompile(`CVE-\d{4}-\d+`)

// LocalCVEs indicizza le scansioni locali: CVE -> immagini che la contengono (escluse le accettate).
func (s *Scanner) LocalCVEs() map[string][]string {
	out := map[string][]string{}
	for _, img := range s.Images() {
		r := s.State(img).Result
		if r == nil {
			continue
		}
		seen := map[string]bool{}
		for _, v := range r.Vulns {
			if v.Ignored != nil {
				continue
			}
			for _, id := range cveID.FindAllString(v.ID+" "+strings.Join(v.Aliases, " "), -1) {
				if !seen[id] {
					seen[id] = true
					out[id] = append(out[id], img)
				}
			}
		}
	}
	return out
}
