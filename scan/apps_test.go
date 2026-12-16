package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostApps(t *testing.T) {
	old := hostRoot
	defer func() { hostRoot = old }()
	hostRoot = t.TempDir()
	t.Setenv("HOME", "/home/u")
	write := func(p, s string) {
		p = filepath.Join(hostRoot, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("home/u/app/package.json", `{"name":"mio-progetto","version":"1.0.0"}`)
	write("home/u/app/node_modules/@a/b/package.json", `{"name":"@a/b","version":"1.2.3"}`)
	write("home/u/app/node_modules/x/package.json", `{"name":"x\nrm -rf /","version":"1.0.0"}`)
	write("home/u/.cache/node_modules/y/package.json", `{"name":"y","version":"1.0.0"}`)
	write("home/u/v/lib/python3.14/site-packages/Foo_Bar-2.0.dist-info/METADATA", "Name: Foo_Bar\nVersion: 2.0\n\nVersion: 9\n")
	write("home/u/.config/user-dirs.dirs", `XDG_DOWNLOAD_DIR="$HOME/Scaricati"`+"\n")
	write("home/u/Scaricati/p/node_modules/z/package.json", `{"name":"z","version":"1.0.0"}`)
	write("home/u/copiato/pyvenv.cfg", "")
	write("home/u/copiato/bin/pip", "#!/home/altro/.venv/bin/python3\n")
	write("home/u/copiato/lib/python3.12/site-packages/q-1.0.dist-info/METADATA", "Name: q\nVersion: 1.0\n")
	files := map[string]any{}
	hostApps(files)
	_, pkgs := collect(files)
	app := filepath.Join(hostRoot, "home/u/app")
	if len(pkgs) != 2 || !pkgs[Pkg{"npm", "@a/b", "1.2.3"}][app] ||
		!pkgs[Pkg{"PyPI", "foo-bar", "2.0"}][filepath.Join(hostRoot, "home/u/v")] {
		t.Fatal(pkgs)
	}
}

func TestLangNotApt(t *testing.T) {
	r := &Result{Info: Info{Image: Host}, Vulns: []Vuln{{ID: "G", Eco: "npm", Pkg: "x", Ver: "1.0.0", Fixed: "1.0.1", Where: []string{"/home/u/app"}}}}
	if u := upgradesFor(r); len(u.pkgs) != 0 {
		t.Fatal("un pacchetto npm non si aggiorna con apt", u.pkgs)
	}
	plan := strings.Join(FixPlan(r), "\n")
	if strings.Contains(plan, "apt-get") || !strings.Contains(plan, "# npm x 1.0.0 -> 1.0.1 in /home/u/app") {
		t.Fatal(plan)
	}
	// due intervalli in due voci "affected": vale quello che contiene la versione installata
	v := &osvVuln{Affected: make([]affected, 2)}
	for i, e := range [][2]string{{"0", "1.5.0"}, {"2.0.0", "2.3.0"}} {
		a := &v.Affected[i]
		a.Package.Name, a.Package.Ecosystem = "x", "npm"
		a.Ranges = append(a.Ranges, struct {
			Events []map[string]string `json:"events"`
		}{[]map[string]string{{"introduced": e[0]}, {"fixed": e[1]}}})
	}
	if got := fixedVersion(v, "x", "npm", "2.1.0"); got != "2.3.0" {
		t.Fatal(got)
	}
}
