package scan

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var digits = regexp.MustCompile(`\d+`)

// semverLess confronta versioni tipo 1.25.10 / v0.38.0 numericamente.
// shortcut: ignora i suffissi pre-release (-rc1 ecc.), basta per scegliere la versione di fix più alta.
func semverLess(a, b string) bool {
	pa := digits.FindAllString(strings.SplitN(strings.SplitN(a, "-", 2)[0], "+", 2)[0], -1)
	pb := digits.FindAllString(strings.SplitN(strings.SplitN(b, "-", 2)[0], "+", 2)[0], -1)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x < y
		}
	}
	return len(pa) < len(pb)
}

func uniq(v []Vuln, keep func(Vuln) bool) int {
	ids := map[string]bool{}
	for _, x := range v {
		if keep(x) {
			ids[x.ID] = true
		}
	}
	return len(ids)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FixPlan restituisce il piano di correzione: righe che iniziano con '#' sono commenti, le altre comandi.
func FixPlan(r *Result) []string {
	all := func(Vuln) bool { return true }
	hasFix := func(v Vuln) bool { return v.Fixed != "" }
	plan := []string{
		fmt.Sprintf("# Piano di correzione per %s (%s)", r.Info.Image, r.Info.OS),
		fmt.Sprintf("# %d CVE correggibili su %d", uniq(r.Vulns, hasFix), uniq(r.Vulns, all)), "",
	}
	var osv, gov []Vuln
	for _, v := range r.Vulns {
		if v.Fixed == "" {
			continue
		}
		if v.Eco == "Go" {
			gov = append(gov, v)
		} else {
			osv = append(osv, v)
		}
	}
	if len(osv) > 0 {
		bins := map[string]bool{}
		for _, v := range osv {
			for _, w := range v.Where {
				bins[w] = true
			}
		}
		b := strings.Join(sortedKeys(bins), " ")
		plan = append(plan, fmt.Sprintf("# Pacchetti OS (%s): %d CVE", osv[0].Eco, uniq(osv, all)))
		switch r.Info.PkgManager {
		case "apt":
			plan = append(plan, "RUN apt-get update && apt-get install -y --only-upgrade "+b+" && rm -rf /var/lib/apt/lists/*")
		case "apk":
			plan = append(plan, "RUN apk upgrade --no-cache "+b)
		default:
			plan = append(plan,
				"# Nessun package manager nell'immagine (distroless/static): si corregge aggiornando la base.",
				"# Fai il pull della versione più recente dell'immagine base indicata nel FROM, poi ricostruisci:",
				"docker build --pull --no-cache -t <immagine> .",
				"# Pacchetti da aggiornare: "+b)
		}
		plan = append(plan, "")
	}
	std, mods, bins := "", map[string]string{}, map[string]bool{}
	for _, v := range gov {
		for _, w := range v.Where {
			bins[w] = true
		}
		if v.Pkg == "stdlib" {
			if std == "" || semverLess(std, v.Fixed) {
				std = v.Fixed
			}
			continue
		}
		fv := v.Fixed
		if !strings.HasPrefix(fv, "v") {
			fv = "v" + fv
		}
		if cur, ok := mods[v.Pkg]; !ok || semverLess(cur, fv) {
			mods[v.Pkg] = fv
		}
	}
	if std != "" {
		plan = append(plan,
			fmt.Sprintf("# Toolchain Go: %d CVE nella stdlib, serve Go >= %s", uniq(gov, func(v Vuln) bool { return v.Pkg == "stdlib" }), std),
			"go get toolchain@go"+std,
			"# e nel Dockerfile: FROM golang:"+std+" (stage di build)", "")
	}
	if len(mods) > 0 {
		plan = append(plan, fmt.Sprintf("# Moduli Go (%d), nel repo del servizio:", len(mods)))
		names := make([]string, 0, len(mods))
		for m := range mods {
			names = append(names, m)
		}
		sort.Strings(names)
		for _, m := range names {
			plan = append(plan, "go get "+m+"@"+mods[m])
		}
		plan = append(plan, "go mod tidy", "")
	}
	if len(gov) > 0 {
		plan = append(plan, "# Binari Go coinvolti: "+strings.Join(sortedKeys(bins), ", "), "")
	}
	nofix := map[string]bool{}
	for _, v := range r.Vulns {
		if v.Fixed == "" {
			nofix[v.ID] = true
		}
	}
	if len(nofix) > 0 {
		plan = append(plan, fmt.Sprintf("# Senza fix disponibile (%d): %s", len(nofix), strings.Join(sortedKeys(nofix), ", ")))
	}
	return plan
}
