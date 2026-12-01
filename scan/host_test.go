package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHostPlanParts(t *testing.T) {
	status := "Package: openssl\nStatus: install ok installed\nVersion: 3.0-1\n\n" +
		"Package: linux-image-generic-hwe-26.04\nStatus: install ok installed\nSource: linux-meta\nVersion: 7.0\n\n" +
		"Package: linux-image-old-generic\nStatus: deinstall ok config-files\nVersion: 6.0\n"
	r := &Result{Info: Info{Image: Host, PkgManager: "apt"}, Vulns: []Vuln{
		{ID: "A", Eco: "Ubuntu:26.04:LTS", Pkg: "linux", Fixed: "2", Where: []string{"linux-libc-dev"}},
	}}
	if got := hostTargets(r, status); !slices.Equal(got, []string{"linux-image-generic-hwe-26.04", "linux-libc-dev"}) {
		t.Fatal(got)
	}

	ups, err := parseSimulation("Reading...\nInst libc6:i386 [2.1] (2.2 Ubuntu:26.04 [i386])\nInst linux-new (7.1 Ubuntu [amd64])\nConf libc6\n")
	if err != nil || len(ups) != 2 || ups[0] != (HostUpgrade{"libc6:i386", "2.1", "2.2"}) || ups[1].From != "" {
		t.Fatal(ups, err)
	}
	args := aptInstallArgs(ups)
	if args[len(args)-1] != "libc6:i386" || !slices.Contains(args, "--no-remove") {
		t.Fatal(args)
	}
	if _, err := parseSimulation("Remv foo [1]\n"); err == nil {
		t.Fatal("una rimozione deve bloccare")
	}
	if _, err := parseSimulation("Inst -oAPT::x=1 [1] (2 x [a])\n"); err == nil {
		t.Fatal("un nome che sembra un'opzione deve bloccare")
	}
	if plan := strings.Join(FixPlan(r), "\n"); !strings.Contains(plan, "sudo apt-get install --only-upgrade linux-libc-dev") || strings.Contains(plan, "RUN ") {
		t.Fatal(plan)
	}
	if s := Summarize([]*Result{r}, 5); s.Images != 0 {
		t.Fatal("il PC non entra nel riepilogo delle immagini")
	}
}

func TestOldKernels(t *testing.T) {
	status := ""
	for _, n := range []string{"linux-image-7.0.0-43-generic", "linux-headers-7.0.0-43", "linux-image-7.0.0-44-generic"} {
		status += "Package: " + n + "\nStatus: install ok installed\nVersion: 1\n\n"
	}
	p := &HostPlan{Missing: []string{"linux-headers-7.0.0-43", "linux-headers-7.0.0-44", "openssl"}}
	splitOldKernels(p, "7.0.0-44-generic", status)
	if !slices.Equal(p.OldKernels, []string{"7.0.0-43"}) || !slices.Equal(p.Missing, []string{"linux-headers-7.0.0-44", "openssl"}) ||
		!slices.Equal(p.RemovePkgs, []string{"linux-headers-7.0.0-43", "linux-image-7.0.0-43-generic"}) {
		t.Fatalf("%+v", p)
	}
	// avviato col kernel vecchio: quello nuovo non va mai proposto per la rimozione
	p = &HostPlan{Missing: []string{"linux-image-7.0.0-44-generic"}}
	splitOldKernels(p, "7.0.0-43-generic", status)
	if len(p.RemovePkgs) != 0 {
		t.Fatalf("%+v", p)
	}
	want := []string{"linux-image-7.0.0-43-generic"}
	if checkRemoval("Remv linux-image-7.0.0-43-generic [1]\n", want) != nil ||
		checkRemoval("Remv linux-image-generic [1]\n", want) == nil || checkRemoval("Inst linux-x (2 y [a])\n", want) == nil {
		t.Fatal("controllo della rimozione errato")
	}
}

func TestHostFiles(t *testing.T) {
	old := hostRoot
	defer func() { hostRoot = old }()
	hostRoot = t.TempDir()
	if HostSupported() {
		t.Fatal("senza dpkg non è supportato")
	}
	write := func(p, s string) {
		p = filepath.Join(hostRoot, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(dpkgStatus, "Package: openssl\nStatus: install ok installed\nVersion: 3.0-1\n")
	write("etc/os-release", "ID=ubuntu\nVERSION_ID=\"26.04\"\n")
	files, err := hostFiles()
	if err != nil {
		t.Fatal(err)
	}
	if _, pkgs := collect(files); pkgs[Pkg{"Ubuntu:26.04:LTS", "openssl", "3.0-1"}] == nil {
		t.Fatal(pkgs)
	}
	if !hostChanged("2000-01-01 00:00:00") || hostChanged("2999-01-01 00:00:00") {
		t.Fatal("obsolescenza del PC errata")
	}
}
