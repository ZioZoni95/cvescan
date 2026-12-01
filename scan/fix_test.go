package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIgnore(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	r := &Result{Info: Info{Image: "reg:5000/app:1"}, Vulns: []Vuln{
		{ID: "DEBIAN-CVE-1", Sev: "HIGH", Aliases: []string{"CVE-1"}, Fixed: "2", Where: []string{"openssl"}},
		{ID: "CVE-2", Sev: "LOW", Where: []string{"x"}},
	}}
	s := &Scanner{}
	if s.Accept(Ignore{ID: "CVE-1"}) == nil || s.Accept(Ignore{ID: "CVE-1", Reason: "x", Until: "domani"}) == nil {
		t.Fatal("senza motivo o con data errata va rifiutata")
	}
	if err := s.Accept(Ignore{ID: "CVE-1", Repo: Repo("reg:5000/app:1"), Reason: "non usato"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(Ignore{ID: "CVE-2", Reason: "scaduta", Until: "2000-01-01"}); err != nil {
		t.Fatal(err)
	}
	got := applyIgnores(r, s.ignores)
	if got.Vulns[0].Ignored == nil || got.Vulns[1].Ignored != nil || r.Vulns[0].Ignored != nil {
		t.Fatalf("%+v", got.Vulns)
	}
	if st := got.Stats(); st.CVEs != 1 || st.Fixable != 0 {
		t.Fatal(st)
	}
	if len(upgradesFor(got).pkgs) != 0 {
		t.Fatal("le accettate non si correggono")
	}
	if err := s.Unaccept("CVE-1", "reg:5000/app"); err != nil || applyIgnores(r, s.ignores) != r {
		t.Fatal("ripristino", err)
	}
	p, _ := ignorePath()
	os.WriteFile(p, []byte("rotto"), 0o644)
	if s.Accept(Ignore{ID: "CVE-1", Reason: "x"}) == nil {
		t.Fatal("un file illeggibile non va sovrascritto")
	}
}

func TestFixDockerfile(t *testing.T) {
	src := "FROM golang:1.26.2-alpine AS build\nRUN go build\nFROM debian:13\nCOPY --from=build /a /a\n"
	u := upgrades{std: "1.26.11", pkgs: []string{"openssl"}}
	got, notes := fixDockerfile(src, u, "apt")
	want := "FROM golang:1.26.11-alpine AS build\nRUN go build\nFROM debian:13\n" + mark + "\n" + upgradeCmd("apt", u.pkgs) + "\nCOPY --from=build /a /a\n"
	if got != want || len(notes) != 0 {
		t.Fatalf("%q %v", got, notes)
	}
	if again, _ := fixDockerfile(got, u, "apt"); again != want {
		t.Fatalf("non idempotente: %q", again)
	}
	for _, pm := range []string{"apt", "apk"} {
		first, _ := fixDockerfile("FROM x\n", upgrades{pkgs: []string{"openssl"}}, pm)
		second, _ := fixDockerfile(first, upgrades{pkgs: []string{"zlib"}}, pm)
		if !strings.Contains(second, upgradeCmd(pm, []string{"openssl", "zlib"})) || strings.Count(second, mark) != 1 {
			t.Fatalf("la seconda correzione perde la prima: %q", second)
		}
	}
	if got, _ := fixDockerfile("FROM golang:1.26\n", upgrades{std: "1.26.11"}, ""); got != "FROM golang:1.26\n" {
		t.Fatal("un tag parziale non va toccato:", got)
	}
	if got, _ := fixDockerfile("FROM reg.it:5000/image/golang:1.24.4-alpine3.22 AS build\n", upgrades{std: "1.26.11"}, ""); got != "FROM reg.it:5000/image/golang:1.26.11-alpine3.22 AS build\n" {
		t.Fatal("registry privato:", got)
	}
	bad := upgradesFor(&Result{Vulns: []Vuln{{Eco: "Debian:13", Fixed: "1", Where: []string{"a; rm -rf /"}},
		{Eco: "Go", Pkg: "-x", Fixed: "1"}, {Eco: "Go", Pkg: "stdlib", Fixed: "1 && id"}}})
	if len(bad.pkgs) != 0 || len(bad.mods) != 0 || bad.std != "" {
		t.Fatalf("nomi pericolosi accettati: %+v", bad)
	}
	if FixedTag("reg:5000/app:1.0", "patched") != "reg:5000/app:1.0-patched" || FixedTag("app", "cvefix") != "app:latest-cvefix" {
		t.Fatal("tag")
	}
	if df, err := patchDockerfile("i:1", "nonroot", "RUN x"); err != nil || df != "FROM i:1\nUSER 0\nRUN x\nUSER nonroot\n" {
		t.Fatal(df, err)
	}
	if _, err := patchDockerfile("i:1", "a\nRUN y", "RUN x"); err == nil {
		t.Fatal("utente non valido accettato")
	}
}

func TestPreviewApply(t *testing.T) {
	dir := t.TempDir()
	df := filepath.Join(dir, "Dockerfile")
	os.WriteFile(df, []byte("FROM alpine:3\n"), 0o644)
	r := &Result{Info: Info{PkgManager: "apk"}, Vulns: []Vuln{{Eco: "Alpine:v3.22", Fixed: "2", Where: []string{"musl"}}}}
	p, err := PreviewFix(r, dir, func(string) {})
	if err != nil || len(p.Changes) != 1 || !strings.Contains(p.Changes[0].Diff, "+RUN apk upgrade --no-cache musl") {
		t.Fatal(p, err)
	}
	if b, _ := os.ReadFile(df); string(b) != "FROM alpine:3\n" {
		t.Fatal("l'anteprima ha toccato i sorgenti")
	}
	os.WriteFile(df, []byte("FROM alpine:4\n"), 0o644)
	if p.Apply() == nil {
		t.Fatal("applicata su un file cambiato")
	}
	os.WriteFile(df, []byte("FROM alpine:3\n"), 0o644)
	if err := p.Apply(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(df); !strings.Contains(string(b), "apk upgrade") {
		t.Fatal(string(b))
	}
}

func TestRaiseConflicts(t *testing.T) {
	want := map[string]string{"golang.org/x/sys": "v0.44.0", "golang.org/x/net": "v0.62.0"}
	msg := `go: golang.org/x/crypto@v0.58.1 requires golang.org/x/sys@v0.49.0, not golang.org/x/sys@v0.44.0
go: golang.org/x/text@v0.41.0 indirectly requires golang.org/x/sys@v0.47.0, not golang.org/x/sys@v0.44.0`
	if !raiseConflicts(want, msg) || want["golang.org/x/sys"] != "v0.49.0" || want["golang.org/x/net"] != "v0.62.0" {
		t.Fatal(want)
	}
	if raiseConflicts(want, "go: errore diverso") {
		t.Fatal("non c'è nulla da alzare")
	}
}

func TestCompare(t *testing.T) {
	before := &Result{Vulns: []Vuln{{ID: "A", Pkg: "x", Fixed: "2"}, {ID: "B", Pkg: "y"}}}
	after := &Result{Vulns: []Vuln{{ID: "B", Pkg: "y"}, {ID: "C", Pkg: "linux"}, {ID: "C", Pkg: "linux"}}}
	d := Compare(before, after)
	if len(d.Fixed) != 1 || len(d.New) != 1 || d.FixableBefore != 1 || d.FixableAfter != 0 || d.NewFixable != 0 || d.NewByPkg["linux"] != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestAcceptEverywhere(t *testing.T) {
	alpine := Vuln{ID: "ALPINE-CVE-2026-1", Aliases: []string{"CVE-2026-1"}}
	all := Ignore{ID: "DEBIAN-CVE-2026-1"}
	if !all.matches("a:1", alpine, "2026-01-01") {
		t.Fatal("stessa CVE su un'altra distribuzione")
	}
	if all.matches("a:1", Vuln{ID: "ALPINE-CVE-2026-10"}, "2026-01-01") {
		t.Fatal("CVE diversa")
	}
	if (Ignore{ID: "DEBIAN-CVE-2026-1", Repo: "b"}).matches("a:1", alpine, "2026-01-01") {
		t.Fatal("limitata a un altro repository")
	}
}
