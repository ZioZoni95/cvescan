package scan

import (
	"encoding/json"
	"os"
	"reflect"
	"runtime"
	"slices"
	"testing"
)

func TestCVSS3(t *testing.T) {
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
	} {
		if got, ok := cvss3Score(vec); !ok || got != want {
			t.Errorf("%s = %v, want %v", vec, got, want)
		}
	}
	if _, ok := cvss3Score("CVSS:4.0/AV:N"); ok {
		t.Error("CVSS v4 non deve essere calcolato")
	}
}

func TestSeverity(t *testing.T) {
	v := &osvVuln{}
	v.Severity = append(v.Severity, struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	}{"CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
	if s, sc := severity(v); s != "CRITICAL" || sc != 9.8 {
		t.Error(s, sc)
	}
	if s, _ := severity(&osvVuln{DatabaseSpecific: map[string]any{"severity": "MODERATE"}}); s != "MEDIUM" {
		t.Error(s)
	}
	if s, _ := severity(&osvVuln{}); s != "UNKNOWN" {
		t.Error(s)
	}
	got := severityAliases(&osvVuln{Aliases: []string{"CVE-1", "BIT-x-1", "GHSA-a"}})
	if !slices.Equal(got, []string{"GHSA-a", "BIT-x-1", "CVE-1"}) {
		t.Error(got)
	}
	d := &osvVuln{}
	d.Affected = make([]struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
	}, 1)
	d.Affected[0].Package.Name, d.Affected[0].Package.Ecosystem = "glibc", "Debian:13"
	d.Affected[0].EcosystemSpecific = map[string]any{"urgency": "unimportant"}
	if vendorSeverity(d, "glibc", "Debian:13") != "LOW" || vendorSeverity(d, "glibc", "Debian:12") != "" {
		t.Error("vendor severity")
	}
}

func TestParsers(t *testing.T) {
	dpkg := "Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.11-1~deb12u2)\nVersion: 3.0.11-1~deb12u2+b1\nDescription: x\n continuation: line\n\n" +
		"Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2-1\n"
	want := found{{"openssl", "3.0.11-1~deb12u2"}: {"libssl3": true}, {"bash", "5.2-1"}: {"bash": true}}
	if got := dpkgPackages(dpkg); !reflect.DeepEqual(got, want) {
		t.Error(got)
	}
	apk := apkPackages("P:libcrypto3\nV:3.1.0-r0\no:openssl\n\nP:musl\nV:1.2-r0\n")
	if !reflect.DeepEqual(apk, found{{"openssl", "3.1.0-r0"}: {"libcrypto3": true}, {"musl", "1.2-r0"}: {"musl": true}}) {
		t.Error(apk)
	}
	for in, want := range map[[2]string]string{
		{"ubuntu", "22.04"}: "Ubuntu:22.04:LTS", {"ubuntu", "24.10"}: "Ubuntu:24.10", {"alpine", "3.22.1"}: "Alpine:v3.22",
		{"debian", "12"}: "Debian:12", {"wolfi", "20230201"}: "Wolfi", {"fedora", "40"}: "",
	} {
		if got := ecosystem(map[string]string{"ID": in[0], "VERSION_ID": in[1]}); got != want {
			t.Errorf("%v = %q, want %q", in, got, want)
		}
	}
}

func TestCollect(t *testing.T) {
	_, pkgs := collect(map[string]any{
		"etc/os-release":           "ID=wolfi\nPRETTY_NAME=\"Wolfi\"\n",
		"usr/lib/apk/db/installed": "P:glibc\nV:2.38-r1\n",
		"app/bin":                  &GoBin{"go1.22.3", map[string]string{"golang.org/x/net": "v0.17.0"}},
	})
	want := map[Pkg]map[string]bool{
		{"Wolfi", "glibc", "2.38-r1"}: {"glibc": true}, {"Go", "stdlib", "1.22.3"}: {"app/bin": true},
		{"Go", "golang.org/x/net", "v0.17.0"}: {"app/bin": true},
	}
	if !reflect.DeepEqual(pkgs, want) {
		t.Error(pkgs)
	}
}

func TestGoBuildInfo(t *testing.T) {
	exe, _ := os.Executable() // il binario del test è un vero binario Go
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Skip(err)
	}
	gb := goBuildInfo(b)
	if gb == nil || gb.GoVersion != runtime.Version() {
		t.Fatalf("buildinfo: %+v", gb)
	}
	if goBuildInfo([]byte("no go here")) != nil {
		t.Error("falso positivo")
	}
}

func TestFixPlan(t *testing.T) {
	row := func(id, eco, pkg, fixed string, where ...string) Vuln {
		if len(where) == 0 {
			where = []string{"app"}
		}
		return Vuln{ID: id, Eco: eco, Pkg: pkg, Fixed: fixed, Where: where}
	}
	plan := FixPlan(&Result{Info: Info{Image: "i", OS: "Distroless"}, Vulns: []Vuln{
		row("A", "Go", "stdlib", "1.25.10"), row("B", "Go", "stdlib", "1.25.9"),
		row("C", "Go", "golang.org/x/net", "0.38.0"), row("D", "Go", "golang.org/x/net", "0.40.0"),
		row("E", "Debian:13", "openssl", "3.5.1-1", "libssl3t64"), row("F", "Go", "x/y", ""),
	}})
	for _, l := range []string{"go get toolchain@go1.25.10", "go get golang.org/x/net@v0.40.0",
		"docker build --pull --no-cache -t <immagine> .", "# Senza fix disponibile (1): F"} {
		if !slices.Contains(plan, l) {
			t.Errorf("manca %q in %q", l, plan)
		}
	}
	plan = FixPlan(&Result{Info: Info{PkgManager: "apt"}, Vulns: []Vuln{row("E", "Debian:13", "openssl", "1", "libssl3t64", "openssl")}})
	if !slices.Contains(plan, "RUN apt-get update && apt-get install -y --only-upgrade libssl3t64 openssl && rm -rf /var/lib/apt/lists/*") {
		t.Error(plan)
	}
}

func TestFixedVersionBranch(t *testing.T) {
	var v osvVuln
	if err := json.Unmarshal([]byte(`{"affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"events":[
		{"introduced":"0"},{"fixed":"1.25.13"},{"introduced":"1.26.0-0"},{"fixed":"1.26.6"},{"introduced":"1.27.0-0"},{"fixed":"1.27.0-rc.3"}]}]}]}`), &v); err != nil {
		t.Fatal(err)
	}
	for inst, want := range map[string]string{"1.26.5": "1.26.6", "1.25.2": "1.25.13", "1.24.0": "1.25.13"} {
		if got := fixedVersion(&v, "stdlib", "Go", inst); got != want {
			t.Errorf("%s -> %s, want %s", inst, got, want)
		}
	}
}
