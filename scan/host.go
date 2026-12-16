package scan

// Il PC stesso: pacchetti installati con apt/dpkg, e il loro aggiornamento (prima simulato, poi con pkexec).

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Host è il nome con cui il PC compare tra le "immagini" (quelle di Docker hanno sempre un tag, quindi non collide).
const Host = "questo-pc"

var hostRoot = "/" // var: i test la puntano a una cartella finta

const dpkgStatus = "var/lib/dpkg/status"

// HostSupported: solo sistemi con dpkg (Debian, Ubuntu e derivate).
func HostSupported() bool {
	_, err := os.Stat(filepath.Join(hostRoot, dpkgStatus))
	return err == nil
}

// RunningKernel: il kernel in esecuzione adesso, che dopo un aggiornamento non è per forza l'ultimo installato.
func RunningKernel() string {
	b, _ := os.ReadFile(filepath.Join(hostRoot, "proc/sys/kernel/osrelease"))
	return strings.TrimSpace(string(b))
}

// hostFiles legge dal PC gli stessi file che imageFiles estrae da un'immagine.
// Oltre a dpkg aggiunge il software installato fuori da apt (vedi hostApps).
func hostFiles() (map[string]any, error) {
	status, err := os.ReadFile(filepath.Join(hostRoot, dpkgStatus))
	if err != nil {
		return nil, errors.New("questo PC non usa apt/dpkg: " + err.Error())
	}
	rel, err := os.ReadFile(filepath.Join(hostRoot, "etc/os-release"))
	if err != nil {
		return nil, err
	}
	osr := parseOSRelease(string(rel))
	if ecosystem(osr) == "" {
		return nil, errors.New("distribuzione non supportata: " + osr["PRETTY_NAME"])
	}
	files := map[string]any{dpkgStatus: string(status), "etc/os-release": string(rel), "usr/bin/apt-get": true}
	hostApps(files)
	return files, nil
}

// hostChanged: i pacchetti sono cambiati dopo la scansione (aggiornamenti fatti anche fuori da cvescan).
func hostChanged(scanned string) bool {
	t, err := time.ParseInLocation("2006-01-02 15:04:05", scanned, time.Local)
	st, serr := os.Stat(filepath.Join(hostRoot, dpkgStatus))
	return err == nil && serr == nil && st.ModTime().Truncate(time.Second).After(t)
}

type HostUpgrade struct {
	Pkg  string `json:"pkg"`
	From string `json:"from"` // vuoto: pacchetto nuovo tirato dentro dall'aggiornamento
	To   string `json:"to"`
}

type HostPlan struct {
	Upgrades []HostUpgrade `json:"upgrades"`
	Missing  []string      `json:"missing"` // hanno una CVE con fix ma apt non propone un aggiornamento
	// kernel più vecchi di quello in uso con CVE: si correggono solo rimuovendoli, con una conferma a parte
	OldKernels []string `json:"oldKernels"`
	RemovePkgs []string `json:"removePkgs"`
	RemoveNote string   `json:"removeNote"` // perché non si possono rimuovere da qui
	targets    []string
}

var (
	// il kernel nuovo arriva dai meta-pacchetti, che non hanno CVE proprie
	kernelMeta = regexp.MustCompile(`^linux-(image-|headers-)?(generic|virtual|lowlatency|oem)(-hwe)?(-\d+\.\d+[a-z]?)?$`)
	aptName    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$`)
	instLine   = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) `)
	kernelVer  = regexp.MustCompile(`^linux-.*?-(\d+\.\d+\.\d+-\d+)(?:-[a-z]+)?$`)
)

func hostTargets(r *Result, status string) []string {
	targets := upgradesFor(r).pkgs
	if slices.ContainsFunc(targets, func(p string) bool { return strings.HasPrefix(p, "linux-") }) {
		for _, f := range dpkgPackages(status) {
			for bin := range f {
				if kernelMeta.MatchString(bin) && !slices.Contains(targets, bin) {
					targets = append(targets, bin)
				}
			}
		}
		slices.Sort(targets)
	}
	return targets
}

// olderKernel: version (7.0.0-43) è precedente a quella in uso (7.0.0-44-generic).
func olderKernel(version, running string) bool {
	nums := func(s string) (n []int) {
		for _, d := range digits.FindAllString(s, 4) {
			x, _ := strconv.Atoi(d)
			n = append(n, x)
		}
		return
	}
	r := nums(running)
	return len(r) == 4 && slices.Compare(nums(version), r) < 0
}

// splitOldKernels separa i pacchetti dei kernel precedenti a quello in uso (running).
func splitOldKernels(p *HostPlan, running, status string) {
	old, rest := map[string]bool{}, []string{}
	for _, name := range p.Missing {
		if m := kernelVer.FindStringSubmatch(name); m != nil && olderKernel(m[1], running) {
			old[m[1]] = true
		} else {
			rest = append(rest, name)
		}
	}
	p.Missing, p.OldKernels = rest, sortedKeys(old)
	bins := map[string]bool{}
	for _, f := range dpkgPackages(status) {
		for bin := range f {
			if m := kernelVer.FindStringSubmatch(bin); m != nil && old[m[1]] && aptName.MatchString(bin) {
				bins[bin] = true
			}
		}
	}
	p.RemovePkgs = sortedKeys(bins)
}

// checkRemoval: la simulazione deve togliere solo i pacchetti elencati e non installare nulla.
func checkRemoval(out string, want []string) error {
	for l := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		name, _, _ := strings.Cut(f[1], ":")
		switch {
		case f[0] == "Inst":
			return errors.New("apt installerebbe anche " + name)
		case (f[0] == "Remv" || f[0] == "Purg") && !slices.Contains(want, name):
			return errors.New("apt rimuoverebbe anche " + name)
		}
	}
	return nil
}

func simulateRemoval(pkgs []string, log func(string)) error {
	out, err := runIn("", log, "env", append([]string{"LC_ALL=C", "apt-get", "-s", "remove"}, pkgs...)...)
	if err != nil {
		return err
	}
	return checkRemoval(out, pkgs)
}

// RemoveOldKernels rimuove i pacchetti mostrati in anteprima.
func (p *HostPlan) RemoveOldKernels(log func(string)) error {
	if len(p.RemovePkgs) == 0 || p.RemoveNote != "" {
		return errors.New("nessun kernel da rimuovere")
	}
	if err := simulateRemoval(p.RemovePkgs, log); err != nil {
		return err
	}
	_, err := runIn("", log, "pkexec", append([]string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "remove", "-y"}, p.RemovePkgs...)...)
	return err
}

func parseSimulation(out string) ([]HostUpgrade, error) {
	ups := []HostUpgrade{}
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, "Remv ") {
			return nil, errors.New("l'aggiornamento rimuoverebbe dei pacchetti: fallo a mano e controlla")
		}
		if m := instLine.FindStringSubmatch(l); m != nil {
			if !aptName.MatchString(m[1]) {
				return nil, errors.New("nome di pacchetto inatteso: " + m[1])
			}
			ups = append(ups, HostUpgrade{Pkg: m[1], From: m[2], To: m[3]})
		}
	}
	return ups, nil
}

func simulate(targets []string, log func(string)) ([]HostUpgrade, error) {
	args := append([]string{"LC_ALL=C", "apt-get", "-s", "--no-remove", "install", "--only-upgrade"}, targets...)
	out, err := runIn("", log, "env", args...)
	if err != nil {
		return nil, err
	}
	return parseSimulation(out)
}

// PreviewHost chiede ad apt cosa cambierebbe. Non serve root e non modifica nulla.
func PreviewHost(r *Result, log func(string)) (*HostPlan, error) {
	status, err := os.ReadFile(filepath.Join(hostRoot, dpkgStatus))
	if err != nil {
		return nil, err
	}
	p := &HostPlan{Missing: []string{}, OldKernels: []string{}, RemovePkgs: []string{}, Upgrades: []HostUpgrade{}, targets: hostTargets(r, string(status))}
	if len(p.targets) == 0 {
		return p, nil
	}
	if p.Upgrades, err = simulate(p.targets, log); err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, u := range p.Upgrades {
		name, _, _ := strings.Cut(u.Pkg, ":")
		done[name] = true
	}
	for _, t := range upgradesFor(r).pkgs {
		if !done[t] {
			p.Missing = append(p.Missing, t)
		}
	}
	splitOldKernels(p, RunningKernel(), string(status))
	if len(p.RemovePkgs) > 0 {
		if err := simulateRemoval(p.RemovePkgs, log); err != nil {
			p.RemoveNote = err.Error()
		}
	}
	return p, nil
}

// aptInstallArgs: solo i pacchetti già installati (le dipendenze nuove le tira dentro apt), nessuna rimozione,
// e i file di configurazione modificati restano quelli dell'utente.
func aptInstallArgs(ups []HostUpgrade) []string {
	args := []string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-remove", "--only-upgrade",
		"-o", "Dpkg::Options::=--force-confold"}
	for _, u := range ups {
		if u.From != "" {
			args = append(args, u.Pkg)
		}
	}
	return args
}

// Apply esegue l'aggiornamento mostrato; la password la chiede il sistema (pkexec).
func (p *HostPlan) Apply(log func(string)) error {
	if len(p.Upgrades) == 0 {
		return errors.New("niente da aggiornare")
	}
	now, err := simulate(p.targets, log)
	if err != nil {
		return err
	}
	if !slices.Equal(now, p.Upgrades) {
		return errors.New("apt ora propone modifiche diverse da quelle mostrate: rifai l'anteprima")
	}
	_, err = runIn("", log, "pkexec", aptInstallArgs(p.Upgrades)...)
	return err
}

// RefreshApt scarica l'elenco aggiornato dei pacchetti (apt-get update).
func RefreshApt(log func(string)) error {
	_, err := runIn("", log, "pkexec", "apt-get", "update")
	return err
}
