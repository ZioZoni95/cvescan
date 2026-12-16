package scan

import (
	"fmt"
	"regexp"
	"slices"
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

// outsideApt: una riga di commento per ogni pacchetto npm, Python o modulo Go del PC con una versione corretta.
func outsideApt(vulns []Vuln) []string {
	fixed, where := map[string]string{}, map[string][]string{}
	for _, v := range vulns {
		if v.Fixed == "" || !isLang(v.Eco) && v.Eco != "Go" || !safeVer.MatchString(v.Fixed) {
			continue
		}
		k := v.Eco + " " + v.Pkg + " " + v.Ver
		if cur := fixed[k]; cur == "" || semverLess(cur, v.Fixed) {
			fixed[k], where[k] = v.Fixed, v.Where
		}
	}
	out := []string{}
	for k, f := range fixed {
		line := "# " + k + " -> " + f + " in " + where[k][0]
		if n := len(where[k]); n > 1 {
			line += fmt.Sprintf(" (+%d)", n-1)
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

// FixPlan restituisce il piano di correzione: righe che iniziano con '#' sono commenti, le altre comandi.
func FixPlan(r *Result) []string {
	c := *r // le CVE accettate non entrano nel piano; i nomi non validi nemmeno (il piano si incolla in shell)
	c.Vulns = slices.DeleteFunc(slices.Clone(r.Vulns), func(v Vuln) bool { return v.Ignored != nil })
	r = &c
	u := upgradesFor(r)
	all := func(Vuln) bool { return true }
	hasFix := func(v Vuln) bool { return v.Fixed != "" }
	plan := []string{
		fmt.Sprintf("# Piano di correzione per %s (%s)", r.Info.Image, r.Info.OS),
		fmt.Sprintf("# %d CVE correggibili su %d", uniq(r.Vulns, hasFix), uniq(r.Vulns, all)), "",
	}
	if r.Info.Image == Host {
		if len(u.pkgs) > 0 {
			plan = append(plan, "# Pacchetti installati su questo PC (il kernel nuovo vale dopo il riavvio)",
				"sudo apt-get update", "sudo apt-get install --only-upgrade "+strings.Join(u.pkgs, " "))
		}
		if other := outsideApt(r.Vulns); len(other) > 0 {
			plan = append(plan, "", "# Fuori da apt: si aggiornano a mano, nel progetto o programma indicato")
			plan = append(plan, other...)
		}
		return plan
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
		b := strings.Join(u.pkgs, " ")
		plan = append(plan, fmt.Sprintf("# Pacchetti OS (%s): %d CVE", osv[0].Eco, uniq(osv, all)))
		if run := upgradeCmd(r.Info.PkgManager, u.pkgs); run != "" {
			plan = append(plan, run)
		} else {
			plan = append(plan,
				"# Nessun package manager nell'immagine (distroless/static): si corregge aggiornando la base.",
				"# Fai il pull della versione più recente dell'immagine base indicata nel FROM, poi ricostruisci:",
				"docker build --pull --no-cache -t <immagine> .",
				"# Pacchetti da aggiornare: "+b)
		}
		plan = append(plan, "")
	}
	std, mods, bins := u.std, u.mods, map[string]bool{}
	for _, v := range gov {
		for _, w := range v.Where {
			bins[w] = true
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
