package scan

// Riepilogo di tutte le immagini scansionate, per la panoramica.

import (
	"regexp"
	"sort"
)

var fixedTag = regexp.MustCompile(`-(patched|cvefix)$`)

type Upgrade struct {
	Pkg    string `json:"pkg"`
	Go     bool   `json:"go"`
	CVEs   int    `json:"cves"`   // CVE correggibili distinte
	Images int    `json:"images"` // immagini (tag) interessate
	Sev    string `json:"sev"`    // la peggiore
}

type Summary struct {
	Images  int            `json:"images"` // scansionate, escluse le copie corrette
	CVEs    int            `json:"cves"`
	Fixable int            `json:"fixable"`
	BySev   map[string]int `json:"bySev"` // CVE distinte, alla severità peggiore vista
	Top     []Upgrade      `json:"top"`
}

// Summarize conta ogni CVE una volta sola, anche se compare in più immagini o pacchetti.
// Le accettate e le copie create da «Correggi» non contano.
func Summarize(results []*Result, top int) Summary {
	type agg struct {
		ids, images map[string]bool
		sev         int
	}
	s := Summary{BySev: map[string]int{}, Top: []Upgrade{}}
	worst, fixable := map[string]int{}, map[string]bool{}
	ups := map[Upgrade]*agg{}
	for _, r := range results {
		if r == nil || r.Info.Image == Host || fixedTag.MatchString(r.Info.Image) {
			continue
		}
		s.Images++
		for _, v := range r.Vulns {
			if v.Ignored != nil {
				continue
			}
			sev := SevIndex(v.Sev)
			if cur, ok := worst[v.ID]; !ok || sev < cur {
				worst[v.ID] = sev
			}
			if v.Fixed == "" {
				continue
			}
			fixable[v.ID] = true
			k := Upgrade{Pkg: v.Pkg, Go: v.Eco == "Go"}
			a := ups[k]
			if a == nil {
				a = &agg{ids: map[string]bool{}, images: map[string]bool{}, sev: sev}
				ups[k] = a
			}
			a.ids[v.ID], a.images[r.Info.Image], a.sev = true, true, min(a.sev, sev)
		}
	}
	for _, sev := range worst {
		s.BySev[Sevs[sev]]++
	}
	s.CVEs, s.Fixable = len(worst), len(fixable)
	for k, a := range ups {
		k.CVEs, k.Images, k.Sev = len(a.ids), len(a.images), Sevs[a.sev]
		s.Top = append(s.Top, k)
	}
	sort.Slice(s.Top, func(i, j int) bool {
		a, b := s.Top[i], s.Top[j]
		if a.CVEs != b.CVEs {
			return a.CVEs > b.CVEs
		}
		if a.Images != b.Images {
			return a.Images > b.Images
		}
		return a.Pkg < b.Pkg
	})
	s.Top = s.Top[:min(top, len(s.Top))]
	return s
}

// Summary riepiloga le immagini presenti in locale.
func (s *Scanner) Summary() Summary {
	var all []*Result
	for _, img := range s.Images() {
		all = append(all, s.State(img).Result)
	}
	return Summarize(all, 10)
}
