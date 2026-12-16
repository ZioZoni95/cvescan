//go:build gui

package gui

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"cvescan/scan"
)

// FixOutcome è il risultato di una correzione; Delta è nil se non è stata ricostruita un'immagine.
type FixOutcome struct {
	Applied []string    `json:"applied"`
	Delta   *scan.Delta `json:"delta"`
}

func (a *App) Accept(id, image, reason, until string, everywhere bool) error {
	ig := scan.Ignore{ID: id, Reason: reason, Until: until}
	if !everywhere {
		ig.Repo = scan.Repo(image)
	}
	return a.sc.Accept(ig)
}

func (a *App) Unaccept(id, repo string) error { return a.sc.Unaccept(id, repo) }

func (a *App) ProjectDirs(image string) []string {
	return append([]string{}, scan.ProjectDirs(image)...)
}

func (a *App) PickDir() (string, error) {
	return runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{Title: "Cartella del progetto (Dockerfile / go.mod)"})
}

// start prenota l'unico lavoro di correzione e restituisce il risultato dell'immagine e il logger.
func (a *App) start(image string) (*scan.Result, func(string), error) {
	r := a.sc.State(image).Result
	if r == nil {
		return nil, nil, errors.New("immagine non scansionata")
	}
	if !a.job.TryLock() {
		return nil, nil, errors.New("c'è già una correzione in corso")
	}
	return r, func(m string) { runtime.EventsEmit(a.ctx, "fixlog", m) }, nil
}

func (a *App) PreviewFix(image, dir string) (*scan.FixPreview, error) {
	if dir == "" {
		return nil, errors.New("scegli la cartella del progetto")
	}
	r, log, err := a.start(image)
	if err != nil {
		return nil, err
	}
	defer a.job.Unlock()
	a.preview, a.previewImage = nil, ""
	p, err := scan.PreviewFix(r, dir, log)
	if err == nil {
		a.preview, a.previewImage = p, image
		if e := scan.RememberProject(image, p.Dir); e != nil {
			log("cartella non memorizzata: " + e.Error())
		}
	}
	return p, err
}

// ApplyFix applica l'anteprima mostrata (non contenuti arrivati dal frontend) e, se richiesto, ricostruisce e riscansiona.
func (a *App) ApplyFix(image string, rebuild bool) (FixOutcome, error) {
	out := FixOutcome{Applied: []string{}}
	before, log, err := a.start(image)
	if err != nil {
		return out, err
	}
	defer a.job.Unlock()
	p := a.preview
	if p == nil || a.previewImage != image {
		return out, errors.New("prima calcola l'anteprima")
	}
	if err := p.Apply(); err != nil {
		return out, err
	}
	a.preview = nil
	for _, c := range p.Changes {
		out.Applied = append(out.Applied, c.Path)
	}
	if !rebuild {
		return out, nil
	}
	tag := scan.FixedTag(image, "cvefix")
	if err := scan.Build(p.Dir, tag, log); err != nil {
		return out, errors.New("i sorgenti sono stati modificati, ma la build è fallita (git diff per rivederli)\n" + err.Error())
	}
	out.Delta, err = a.verify(before, tag, log)
	return out, err
}

func (a *App) PatchImage(image string) (FixOutcome, error) {
	out := FixOutcome{Applied: []string{}}
	before, log, err := a.start(image)
	if err != nil {
		return out, err
	}
	defer a.job.Unlock()
	tag, err := scan.PatchImage(before, log)
	if err != nil {
		return out, err
	}
	out.Delta, err = a.verify(before, tag, log)
	return out, err
}

func (a *App) verify(before *scan.Result, tag string, log func(string)) (*scan.Delta, error) {
	if err := a.sc.Refresh(); err != nil && tag != scan.Host {
		return nil, err
	}
	after, err := a.sc.ScanNow(tag, log)
	if err != nil {
		return nil, err
	}
	if st := a.sc.State(tag); st.Result != nil {
		after = st.Result // con le CVE accettate segnate, come "before"
	}
	d := scan.Compare(before, after)
	return &d, nil
}

// PreviewHost simula l'aggiornamento del PC; il piano resta nel backend. only: un solo pacchetto sorgente, "" = tutti.
func (a *App) PreviewHost(only string) (*scan.HostPlan, error) {
	r, log, err := a.start(scan.Host)
	if err != nil {
		return nil, err
	}
	defer a.job.Unlock()
	a.hostPlan, err = scan.PreviewHost(onlyPkg(r, only), log)
	return a.hostPlan, err
}

func onlyPkg(r *scan.Result, pkg string) *scan.Result {
	if pkg == "" {
		return r
	}
	c := *r
	c.Vulns = slices.DeleteFunc(slices.Clone(r.Vulns), func(v scan.Vuln) bool { return v.Pkg != pkg })
	return &c
}

// HostOutcome: cosa è cambiato sul PC e il confronto prima/dopo.
type HostOutcome struct {
	Updated int         `json:"updated"` // pacchetti toccati
	Removed bool        `json:"removed"`
	Reboot  bool        `json:"reboot"`
	Delta   *scan.Delta `json:"delta"`
}

func (a *App) ApplyHost() (HostOutcome, error) {
	return a.hostChange(func(p *scan.HostPlan, log func(string)) (int, error) { return len(p.Upgrades), p.Apply(log) })
}

func (a *App) RemoveOldKernels() (HostOutcome, error) {
	out, err := a.hostChange(func(p *scan.HostPlan, log func(string)) (int, error) {
		return len(p.RemovePkgs), p.RemoveOldKernels(log)
	})
	out.Removed = true
	return out, err
}

// hostChange esegue una modifica del PC già vista in anteprima, poi riscansiona e confronta.
func (a *App) hostChange(change func(*scan.HostPlan, func(string)) (int, error)) (HostOutcome, error) {
	var out HostOutcome
	before, log, err := a.start(scan.Host)
	if err != nil {
		return out, err
	}
	defer a.job.Unlock()
	p := a.hostPlan
	if p == nil {
		return out, errors.New("prima calcola l'anteprima")
	}
	a.hostPlan = nil
	a.installing.Store(true)
	n, err := change(p, log)
	a.installing.Store(false)
	if err != nil {
		return out, err
	}
	out.Updated = n
	_, statErr := os.Stat("/var/run/reboot-required")
	out.Reboot = statErr == nil
	out.Delta, err = a.verify(before, scan.Host, log)
	if err != nil {
		err = fmt.Errorf("pacchetti modificati, ma la verifica non è riuscita (premi «Riscansiona»): %w", err)
	}
	return out, err
}

// RefreshApt aggiorna l'elenco dei pacchetti disponibili.
func (a *App) RefreshApt() error {
	_, log, err := a.start(scan.Host)
	if err != nil {
		return err
	}
	defer a.job.Unlock()
	a.hostPlan = nil
	return scan.RefreshApt(log)
}

func (a *App) BaseUsers(image string) ([]scan.BaseUse, error) {
	return scan.BaseUsers(image, a.sc.State(image).Result)
}

// PreviewBase: tags è "file:riga" -> nuovo tag; valgono solo le righe trovate dalla ricerca.
func (a *App) PreviewBase(image string, tags map[string]string) (*scan.FixPreview, error) {
	r, _, err := a.start(image)
	if err != nil {
		return nil, err
	}
	defer a.job.Unlock()
	a.preview, a.previewImage = nil, ""
	uses, err := scan.BaseUsers(image, r)
	if err != nil {
		return nil, err
	}
	p, err := scan.PreviewBase(uses, tags)
	if err == nil {
		a.preview, a.previewImage = p, image
	}
	return p, err
}
