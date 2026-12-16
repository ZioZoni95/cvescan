package scan

import (
	"strconv"
	"strings"
)

// Pkg identifica un pacchetto da interrogare su OSV.
type Pkg struct{ Eco, Name, Version string }

func parseOSRelease(text string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = strings.Trim(v, `"`)
		}
	}
	return m
}

// ecosystem mappa os-release sull'ecosystem OSV ("" se non supportato).
func ecosystem(osr map[string]string) string {
	id, v := osr["ID"], osr["VERSION_ID"]
	switch {
	case id == "debian" && v != "":
		return "Debian:" + strings.Split(v, ".")[0]
	case id == "ubuntu" && v != "":
		p := strings.Split(v, ".")
		if y, err := strconv.Atoi(p[0]); err == nil && len(p) > 1 && y%2 == 0 && p[1] == "04" {
			return "Ubuntu:" + v + ":LTS"
		}
		return "Ubuntu:" + v
	case id == "alpine" && v != "":
		p := strings.Split(v, ".")
		if len(p) > 1 {
			return "Alpine:v" + p[0] + "." + p[1]
		}
	case id == "wolfi":
		return "Wolfi" // rolling: ecosystem senza versione
	case id == "chainguard":
		return "Chainguard"
	}
	return ""
}

func stanzas(text string) []map[string]string {
	var out []map[string]string
	for _, block := range strings.Split(text, "\n\n") {
		f := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				continue // righe di continuazione (Description ecc.): non servono
			}
			if k, v, ok := strings.Cut(line, ":"); ok {
				f[k] = strings.TrimSpace(v)
			}
		}
		if len(f) > 0 {
			out = append(out, f)
		}
	}
	return out
}

type found map[[2]string]map[string]bool // (nome, versione) -> dove

func (f found) add(name, ver, where string) {
	k := [2]string{name, ver}
	if f[k] == nil {
		f[k] = map[string]bool{}
	}
	f[k][where] = true
}

// dpkgPackages: OSV indicizza Debian/Ubuntu per pacchetto sorgente, quindi la chiave è (sorgente, versione sorgente).
func dpkgPackages(text string) found {
	out := found{}
	for _, f := range stanzas(text) {
		pkg, ok := f["Package"]
		if st, has := f["Status"]; !ok || has && !strings.HasSuffix(st, " installed") {
			continue
		}
		name, ver := pkg, f["Version"]
		if src, ok := f["Source"]; ok {
			p := strings.Fields(src)
			name = p[0]
			if len(p) > 1 {
				ver = strings.Trim(p[1], "()")
			}
		}
		out.add(name, ver, pkg)
	}
	return out
}

func apkPackages(text string) found {
	out := found{}
	for _, block := range strings.Split(text, "\n\n") {
		f := map[string]string{}
		for _, l := range strings.Split(block, "\n") {
			if len(l) > 1 && l[1] == ':' {
				f[l[:1]] = l[2:]
			}
		}
		if p, ok := f["P"]; ok {
			name := p
			if o := f["o"]; o != "" {
				name = o
			}
			out.add(name, f["V"], p)
		}
	}
	return out
}

// collect -> (os-release, pacchetti con l'elenco di dove sono stati trovati)
func collect(files map[string]any) (map[string]string, map[Pkg]map[string]bool) {
	text := func(p string) string { s, _ := files[p].(string); return s }
	rel := text("etc/os-release")
	if rel == "" {
		rel = text("usr/lib/os-release")
	}
	osr := parseOSRelease(rel)
	eco := ecosystem(osr)
	pkgs := map[Pkg]map[string]bool{}
	add := func(f found, e string) {
		for k, where := range f {
			key := Pkg{e, k[0], k[1]}
			if pkgs[key] == nil {
				pkgs[key] = map[string]bool{}
			}
			for w := range where {
				pkgs[key][w] = true
			}
		}
	}
	for p, v := range files {
		switch t := v.(type) {
		case *GoBin:
			f := found{}
			if v := strings.Fields(strings.TrimPrefix(t.GoVersion, "go")); strings.HasPrefix(t.GoVersion, "go") && len(v) > 0 {
				f.add("stdlib", v[0], p)
			}
			for m, ver := range t.Mods {
				f.add(m, ver, p)
			}
			add(f, "Go")
		case *langPkg:
			f := found{}
			f.add(t.Name, t.Version, t.Where)
			add(f, t.Eco)
		case string:
			if eco == "" {
				continue
			}
			if p == "var/lib/dpkg/status" || strings.HasPrefix(p, "var/lib/dpkg/status.d/") {
				add(dpkgPackages(t), eco)
			} else if strings.HasSuffix(p, "apk/db/installed") {
				add(apkPackages(t), eco)
			}
		}
	}
	return osr, pkgs
}
