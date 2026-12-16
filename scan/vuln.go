package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

var Sevs = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

// SevIndex: 0 = CRITICAL ... 4 = UNKNOWN
func SevIndex(s string) int {
	if i := slices.Index(Sevs, s); i >= 0 {
		return i
	}
	return len(Sevs) - 1
}

// urgency del Debian security tracker -> severità (stessa scelta di Trivy: il vendor prevale sul CVSS)
var debianUrgency = map[string]string{"unimportant": "LOW", "low": "LOW", "medium": "MEDIUM", "high": "HIGH"}

var osvURL = "https://api.osv.dev/v1" // var: i test la puntano a un server finto

var httpc = &http.Client{Timeout: 60 * time.Second}

type osvVuln struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected         []affected     `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
	References       []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type affected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific"`
}

// Vuln è una riga del report: una vulnerabilità su un pacchetto.
type Vuln struct {
	Sev     string   `json:"sev"`
	Score   float64  `json:"score,omitempty"`
	ID      string   `json:"id"`
	Eco     string   `json:"eco"`
	Pkg     string   `json:"pkg"`
	Where   []string `json:"where"`
	Ver     string   `json:"ver"`
	Fixed   string   `json:"fixed"`
	Aliases []string `json:"aliases"`
	Summary string   `json:"summary"`
	Details string   `json:"details"`
	Refs    []string `json:"refs"`
	Ignored *Ignore  `json:"ignored,omitempty"` // valorizzato in lettura dallo Scanner
}

type Info struct {
	Image      string   `json:"image"`
	ImageID    string   `json:"image_id"`
	OS         string   `json:"os"`
	Ecosystems []string `json:"ecosystems"`
	Packages   int      `json:"packages"`
	Time       string   `json:"time"`
	Paged      bool     `json:"paged,omitempty"` // letta con tutte le pagine di OSV
	PkgManager string   `json:"pkg_manager,omitempty"`
}

type Result struct {
	Info  Info   `json:"info"`
	Vulns []Vuln `json:"vulns"`
}

func cvss3Score(vector string) (float64, bool) {
	m := map[string]string{}
	for _, p := range strings.Split(vector, "/")[1:] {
		if k, v, ok := strings.Cut(p, ":"); ok {
			m[k] = v
		}
	}
	changed := m["S"] == "C"
	get := func(tbl map[string]float64, k string) (float64, bool) { v, ok := tbl[m[k]]; return v, ok }
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	c, ok1 := get(cia, "C")
	i, ok2 := get(cia, "I")
	a, ok3 := get(cia, "A")
	av, ok4 := get(map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AV")
	ac, ok5 := get(map[string]float64{"L": 0.77, "H": 0.44}, "AC")
	p, ok6 := get(pr, "PR")
	ui, ok7 := get(map[string]float64{"N": 0.85, "R": 0.62}, "UI")
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || (m["S"] != "U" && !changed) {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	x := impact + 8.22*av*ac*p*ui
	if changed {
		x *= 1.08
	}
	x = math.Min(x, 10)
	n := int64(math.Round(x * 100000)) // roundup della spec CVSS 3.1
	if n%10000 == 0 {
		return float64(n) / 100000, true
	}
	return float64(n/10000+1) / 10, true
}

func severity(v *osvVuln) (string, float64) {
	best, have := 0.0, false
	for _, s := range v.Severity {
		if s.Type == "Ubuntu" && slices.Contains(Sevs, strings.ToUpper(s.Score)) {
			return strings.ToUpper(s.Score), 0
		}
		if s.Type == "CVSS_V3" {
			if sc, ok := cvss3Score(s.Score); ok && (!have || sc > best) {
				best, have = sc, true
			}
		}
	}
	// shortcut: i vettori CVSS v4 non vengono calcolati; si ripiega sull'etichetta testuale (es. GHSA)
	if !have {
		label, _ := v.DatabaseSpecific["severity"].(string)
		label = strings.ReplaceAll(strings.ToUpper(label), "MODERATE", "MEDIUM")
		if slices.Contains(Sevs, label) {
			return label, 0
		}
		return "UNKNOWN", 0
	}
	switch {
	case best >= 9:
		return "CRITICAL", best
	case best >= 7:
		return "HIGH", best
	case best >= 4:
		return "MEDIUM", best
	case best > 0:
		return "LOW", best
	}
	return "UNKNOWN", best
}

func vendorSeverity(v *osvVuln, name, eco string) string {
	for _, a := range v.Affected {
		if a.Package.Name == name && a.Package.Ecosystem == eco {
			u, _ := a.EcosystemSpecific["urgency"].(string)
			if s := debianUrgency[strings.TrimSuffix(u, "*")]; s != "" {
				return s
			}
		}
	}
	return ""
}

// fixedVersion: per Go (semver) sceglie il fix dell'intervallo che contiene la versione installata
// (es. 1.26.5 -> 1.26.6, non 1.27.0-rc.3 di un altro ramo). Per i pacchetti distro c'è di norma un solo fix.
func fixedVersion(v *osvVuln, name, eco, installed string) string {
	semver, last := eco == "Go" || isLang(eco), ""
	for _, a := range v.Affected {
		if a.Package.Name != name || a.Package.Ecosystem != eco {
			continue
		}
		fix := ""
		for _, r := range a.Ranges {
			intro := "0"
			for _, e := range r.Events {
				if x, ok := e["introduced"]; ok {
					intro = x
				}
				if f, ok := e["fixed"]; ok {
					if semver && (intro == "0" || !semverLess(installed, intro)) && semverLess(installed, f) {
						return f
					}
					fix = f
				}
			}
		}
		if fix != "" {
			if !semver {
				return fix
			}
			last = fix
		}
	}
	return last
}

// severityAliases: alias da cui prendere la severità quando il record non ne ha (GO-xxxx, CGA-xxxx), in ordine di preferenza.
func severityAliases(v *osvVuln) []string {
	var out []string
	for _, pfx := range []string{"GHSA-", "BIT-", "CVE-"} {
		for _, a := range v.Aliases {
			if strings.HasPrefix(a, pfx) {
				out = append(out, a)
			}
		}
	}
	return out
}

func post(url string, body, out any) error {
	b, _ := json.Marshal(body)
	resp, err := httpc.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func getVuln(id string) (v *osvVuln, err error) {
	for try := 0; try < 3; try++ {
		if v, err = getVulnOnce(id); err == nil {
			return v, nil
		}
		if strings.HasSuffix(err.Error(), "HTTP 404") {
			break
		}
		time.Sleep(time.Duration(try+1) * time.Second)
	}
	return nil, err
}

func getVulnOnce(id string) (*osvVuln, error) {
	resp, err := httpc.Get(osvURL + "/vulns/" + id)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("OSV %s: HTTP %d", id, resp.StatusCode)
	}
	v := &osvVuln{}
	return v, json.NewDecoder(resp.Body).Decode(v)
}

// fetchAll scarica i record in parallelo (16 alla volta). strict: un errore interrompe; altrimenti il record manca.
// Di ogni record si tengono solo le voci "affected" dei pacchetti in keep (nome, ecosistema): quelli di Ubuntu
// elencano ogni variante del kernel (~500 KB l'uno) e migliaia insieme occupavano gigabyte di RAM.
func fetchAll(ids []string, strict bool, keep map[[2]string]bool) (map[string]*osvVuln, error) {
	out := map[string]*osvVuln{}
	var mu sync.Mutex
	var firstErr error
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			v, err := getVuln(id)
			if err == nil {
				for i := range v.Affected {
					if p := &v.Affected[i].Package; p.Ecosystem == "PyPI" {
						p.Name = pyName(p.Name)
					}
				}
				v.Affected = slices.DeleteFunc(v.Affected, func(a affected) bool { return !keep[[2]string{a.Package.Name, a.Package.Ecosystem}] })
				v.Affected = slices.Clip(v.Affected) // libera l'array originale, con le voci scartate
			}
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				out[id] = v
			} else if strict && firstErr == nil {
				firstErr = err
			}
		}()
	}
	wg.Wait()
	return out, firstErr
}

// queryOSV restituisce, per ogni pacchetto, gli ID delle sue vulnerabilità, seguendo tutte le pagine
// (OSV ne dà al massimo 1000 per volta: il kernel Linux ne ha migliaia).
func queryOSV(keys []Pkg) ([][]string, error) {
	type q struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version   string `json:"version"`
		PageToken string `json:"page_token,omitempty"`
	}
	out := make([][]string, len(keys))
	tokens := make([]string, len(keys))
	todo := make([]int, len(keys))
	for i := range keys {
		todo[i] = i
	}
	for page := 0; len(todo) > 0; page++ {
		if page > 100 {
			return nil, fmt.Errorf("OSV: troppe pagine di risultati")
		}
		var next []int
		for i := 0; i < len(todo); i += 1000 {
			chunk := todo[i:min(i+1000, len(todo))]
			qs := make([]q, len(chunk))
			for j, k := range chunk {
				qs[j].Package.Name, qs[j].Package.Ecosystem = keys[k].Name, keys[k].Eco
				qs[j].Version, qs[j].PageToken = keys[k].Version, tokens[k]
			}
			var resp struct {
				Results []struct {
					Vulns []struct {
						ID string `json:"id"`
					} `json:"vulns"`
					NextPageToken string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := post(osvURL+"/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
				return nil, err
			}
			if len(resp.Results) != len(chunk) {
				return nil, fmt.Errorf("OSV: risposta incompleta")
			}
			for j, r := range resp.Results {
				k := chunk[j]
				for _, v := range r.Vulns {
					out[k] = append(out[k], v.ID)
				}
				if tokens[k] = r.NextPageToken; r.NextPageToken != "" {
					next = append(next, k)
				}
			}
		}
		todo = next
	}
	return out, nil
}

// Scan esegue la scansione completa di un'immagine. log riceve i messaggi di avanzamento.
func Scan(image string, log func(string)) (*Result, error) {
	read := imageFiles
	if image == Host {
		log("Leggo i pacchetti installati e cerco in home, /usr/local e /opt ...")
		read = func(string) (map[string]any, error) { return hostFiles() }
	} else {
		log("Estraggo " + image + " ...")
	}
	files, err := read(image)
	if err != nil {
		return nil, err
	}
	osr, pkgs := collect(files)
	ecoSet := map[string]bool{}
	for k := range pkgs {
		ecoSet[k.Eco] = true
	}
	info := Info{Paged: true, Image: image, OS: osr["PRETTY_NAME"], Packages: len(pkgs), Time: time.Now().Format("2006-01-02 15:04:05")}
	if info.OS == "" {
		info.OS = "sconosciuto"
	}
	for e := range ecoSet {
		info.Ecosystems = append(info.Ecosystems, e)
	}
	sort.Strings(info.Ecosystems)
	for p, pm := range PkgManagers {
		if files[p] != nil {
			info.PkgManager = pm
		}
	}
	if id, err := exec.Command("docker", "image", "inspect", "-f", "{{.Id}}", image).Output(); err == nil && image != Host {
		info.ImageID = strings.TrimSpace(string(id))
	}
	res := &Result{Info: info, Vulns: []Vuln{}}
	if len(pkgs) == 0 {
		return res, nil
	}
	log(fmt.Sprintf("%d pacchetti (%s), interrogo OSV ...", len(pkgs), strings.Join(info.Ecosystems, ", ")))
	keys := make([]Pkg, 0, len(pkgs))
	for k := range pkgs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		return a.Eco+"\x00"+a.Name+"\x00"+a.Version < b.Eco+"\x00"+b.Name+"\x00"+b.Version
	})
	type hit struct {
		pkg Pkg
		id  string
	}
	found, err := queryOSV(keys)
	if err != nil {
		return nil, err
	}
	var hits []hit
	for i, ids := range found {
		for _, id := range ids {
			hits = append(hits, hit{keys[i], id})
		}
	}
	idSet := map[string]bool{}
	for _, h := range hits {
		idSet[h.id] = true
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	log(fmt.Sprintf("%d vulnerabilità, scarico i dettagli ...", len(ids)))
	keep := map[[2]string]bool{}
	for _, k := range keys {
		keep[[2]string{k.Name, k.Eco}] = true
	}
	details, err := fetchAll(ids, true, keep)
	if err != nil {
		return nil, err
	}
	aliasSet := map[string]bool{}
	for _, d := range details {
		if s, _ := severity(d); s == "UNKNOWN" {
			for _, a := range severityAliases(d) {
				aliasSet[a] = true
			}
		}
	}
	aliases := make([]string, 0, len(aliasSet))
	for a := range aliasSet {
		aliases = append(aliases, a)
	}
	extra, _ := fetchAll(aliases, false, nil) // molti CVE-xxx non esistono su OSV: si ignorano

	for _, h := range hits {
		d := details[h.id]
		sev, score := severity(d)
		if vs := vendorSeverity(d, h.pkg.Name, h.pkg.Eco); vs != "" {
			sev = vs
		}
		if sev == "UNKNOWN" {
			for _, a := range severityAliases(d) {
				if e := extra[a]; e != nil {
					if sev, score = severity(e); sev != "UNKNOWN" {
						break
					}
				}
			}
		}
		where := make([]string, 0, len(pkgs[h.pkg]))
		for w := range pkgs[h.pkg] {
			where = append(where, w)
		}
		sort.Strings(where)
		summary := d.Summary
		if summary == "" {
			summary, _, _ = strings.Cut(strings.TrimSpace(d.Details), "\n")
		}
		refs := make([]string, 0, len(d.References))
		for _, r := range d.References {
			refs = append(refs, r.URL)
		}
		res.Vulns = append(res.Vulns, Vuln{Sev: sev, Score: score, ID: h.id, Eco: h.pkg.Eco, Pkg: h.pkg.Name,
			Where: where, Ver: h.pkg.Version, Fixed: fixedVersion(d, h.pkg.Name, h.pkg.Eco, h.pkg.Version),
			Aliases: append(slices.Clone(d.Aliases), d.Upstream...), Summary: summary, Details: d.Details, Refs: refs})
	}
	SortVulns(res.Vulns, "severità")
	return res, nil
}

// SortModes sono gli ordinamenti disponibili in TUI e GUI.
var SortModes = []string{"severità", "CVSS", "pacchetto", "ID"}

func SortVulns(v []Vuln, mode string) {
	sort.SliceStable(v, func(i, j int) bool {
		a, b := v[i], v[j]
		switch mode {
		case "CVSS":
			if a.Score != b.Score {
				return a.Score > b.Score
			}
		case "pacchetto":
			if a.Pkg != b.Pkg {
				return a.Pkg < b.Pkg
			}
		case "ID":
			return a.ID < b.ID
		}
		if SevIndex(a.Sev) != SevIndex(b.Sev) {
			return SevIndex(a.Sev) < SevIndex(b.Sev)
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		return a.ID < b.ID
	})
}

// Stats: conteggi del riepilogo. Occurrences è il conteggio per pacchetto binario usato da Harbor/Trivy.
type Stats struct {
	CVEs, Fixable, Occurrences int
	BySev                      map[string]int
}

func (r *Result) Stats() Stats {
	s := Stats{BySev: map[string]int{}}
	ids, fixed := map[string]bool{}, map[string]bool{}
	for _, v := range r.Vulns {
		if v.Ignored != nil {
			continue
		}
		ids[v.ID] = true
		if v.Fixed != "" {
			fixed[v.ID] = true
		}
		s.BySev[v.Sev]++
		s.Occurrences += len(v.Where)
	}
	s.CVEs, s.Fixable = len(ids), len(fixed)
	return s
}
