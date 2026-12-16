//go:build gui

// Package gui è l'interfaccia desktop di cvescan: frontend HTML/CSS/JS in una webview nativa (Wails).
// Compilata solo con -tags gui perché la webview richiede CGO e WebKitGTK.
package gui

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/signal"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"cvescan/scan"
)

//go:embed frontend
var frontend embed.FS

//go:embed icon.png
var iconPNG []byte

// App è l'oggetto esposto al frontend: ogni metodo pubblico diventa window.go.gui.App.<Metodo>().
type App struct {
	ctx context.Context
	sc  *scan.Scanner

	job          sync.Mutex // una correzione alla volta; protegge preview
	preview      *scan.FixPreview
	previewImage string
	hostPlan     *scan.HostPlan
	installing   atomic.Bool    // apt sta modificando il PC: la finestra non si chiude
	quitting     atomic.Bool    // «Esci» dalla barra: chiude davvero
	signals      chan os.Signal // Wails li trasforma in una normale chiusura: qui si riconoscono

	botJob sync.Mutex // un solo scaricamento dei bollettini alla volta
}

// Row è il riepilogo di un'immagine per la dashboard.
type Row struct {
	Name     string         `json:"name"`
	Short    string         `json:"short"`
	Repo     string         `json:"repo"`
	State    string         `json:"state"` // new | scanning | error | done
	Status   string         `json:"status"`
	Error    string         `json:"error"`
	Stale    bool           `json:"stale"`
	OS       string         `json:"os"`
	Time     string         `json:"time"`
	Sev      map[string]int `json:"sev"`
	CVEs     int            `json:"cves"`
	Fixable  int            `json:"fixable"`
	Packages int            `json:"packages"`
}

type Overview struct {
	Total   int   `json:"total"`
	Scanned int   `json:"scanned"`
	Running int   `json:"running"`
	Stale   int   `json:"stale"`
	Images  []Row `json:"images"`
}

type Detail struct {
	Row
	Info        scan.Info   `json:"info"`
	Vulns       []scan.Vuln `json:"vulns"`
	Plan        []string    `json:"plan"`
	Occurrences int         `json:"occurrences"`
	ImageRepo   string      `json:"imageRepo"`
	PatchTag    string      `json:"patchTag"`
	FixTag      string      `json:"fixTag"`
	Kernel      string      `json:"kernel"` // solo per il PC
}

func (a *App) row(img string) Row {
	r := Row{Name: img, Short: path.Base(img), Repo: path.Dir(img), State: "new", Sev: map[string]int{}}
	if r.Repo == "." {
		r.Repo = ""
	}
	st := a.sc.State(img)
	r.Status, r.Stale = st.Status, st.Stale
	if st.Result != nil {
		s := st.Result.Stats()
		r.State, r.OS, r.Time, r.Sev = "done", st.Result.Info.OS, st.Result.Info.Time, s.BySev
		r.CVEs, r.Fixable, r.Packages = s.CVEs, s.Fixable, st.Result.Info.Packages
	}
	switch {
	case st.Scanning:
		r.State = "scanning"
	case st.Err != nil:
		r.State, r.Error = "error", st.Err.Error()
	case st.Result != nil && st.Result.Info.Packages == 0:
		r.State, r.Error = "error", "nessun pacchetto riconosciuto ("+st.Result.Info.OS+")"
	}
	return r
}

func (a *App) Overview() Overview {
	var o Overview
	o.Total, o.Scanned, o.Running, o.Stale = a.sc.Counts()
	o.Images = []Row{}
	for _, img := range a.sc.Images() {
		o.Images = append(o.Images, a.row(img))
	}
	return o
}

func (a *App) Image(name string) Detail {
	d := Detail{Row: a.row(name), Vulns: []scan.Vuln{}, Plan: []string{},
		ImageRepo: scan.Repo(name), PatchTag: scan.FixedTag(name, "patched"), FixTag: scan.FixedTag(name, "cvefix")}
	if name == scan.Host {
		d.Kernel = scan.RunningKernel()
	}
	if r := a.sc.State(name).Result; r != nil {
		d.Info, d.Vulns, d.Plan, d.Occurrences = r.Info, light(r.Vulns), scan.FixPlan(r), r.Stats().Occurrences
	}
	return d
}

// light toglie i testi lunghi: sul PC sono migliaia di righe e 23 MB, da trasferire a ogni cambio di schermata.
func light(vulns []scan.Vuln) []scan.Vuln {
	out := slices.Clone(vulns) // quelle in cache restano intere
	for i := range out {
		out[i].Details, out[i].Refs = "", nil
		if r := []rune(out[i].Summary); len(r) > 200 {
			out[i].Summary = string(r[:200]) + "…"
		}
	}
	return out
}

// Vuln è la riga completa, per il pannello di dettaglio.
func (a *App) Vuln(name, id, pkg, ver string) (scan.Vuln, error) {
	if r := a.sc.State(name).Result; r != nil {
		for _, v := range r.Vulns {
			if v.ID == id && v.Pkg == pkg && v.Ver == ver {
				return v, nil
			}
		}
	}
	return scan.Vuln{}, fmt.Errorf("%s non è più nella scansione", id)
}

func (a *App) Summary() scan.Summary { return a.sc.Summary() }

func (a *App) Scan(name string) { a.sc.Start(name) }
func (a *App) ScanAll() int     { return a.sc.StartAll() }
func (a *App) Refresh() error   { return a.sc.Refresh() }

func (a *App) CopyPlan(name string) error {
	r := a.sc.State(name).Result
	if r == nil {
		return fmt.Errorf("immagine non scansionata")
	}
	return runtime.ClipboardSetText(a.ctx, strings.Join(scan.FixPlan(r), "\n"))
}

// Export salva report JSON + piano: restituisce i percorsi scritti ("" se annullato).
func (a *App) Export(name string) (string, error) {
	r := a.sc.State(name).Result
	if r == nil {
		return "", fmt.Errorf("immagine non scansionata")
	}
	p, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		DefaultFilename: "cvescan-" + scan.SafeName(name) + ".json", Title: "Esporta report",
	})
	if err != nil || p == "" {
		return "", err
	}
	j, plan, err := scan.Export(r, strings.TrimSuffix(p, ".json"))
	return j + "  ·  " + plan, err
}

// OpenURL apre un riferimento nel browser di sistema: solo http(s), i dati arrivano da OSV.
func (a *App) OpenURL(u string) {
	if p, err := url.Parse(u); err == nil && (p.Scheme == "https" || p.Scheme == "http") {
		runtime.BrowserOpenURL(a.ctx, u)
	}
}

// Run apre la finestra principale e blocca finché non viene chiusa; con hidden parte nella barra di sistema.
func Run(sc *scan.Scanner, hidden bool) error {
	a := &App{sc: sc, signals: make(chan os.Signal, 1)}
	signal.Notify(a.signals, os.Interrupt, syscall.SIGTERM)
	assets, _ := fs.Sub(frontend, "frontend")
	stopTray := func() {}
	return wails.Run(&options.App{
		Title: "cvescan", Width: 1360, Height: 860, MinWidth: 980, MinHeight: 600,
		BackgroundColour: &options.RGBA{R: 17, G: 19, B: 24, A: 255},
		AssetServer:      &assetserver.Options{Assets: assets},
		StartHidden:      hidden && waitTray(10*time.Second),
		OnStartup:        func(ctx context.Context) { a.ctx = ctx; stopTray = a.startTray(ctx) },
		OnShutdown:       func(context.Context) { stopTray() },
		Bind:             []any{a},
		OnBeforeClose:    a.beforeClose,
		// riaprire dal menu applicazioni mostra la finestra nascosta, senza un secondo processo
		SingleInstanceLock: &options.SingleInstanceLock{UniqueId: "it.cvescan.gui",
			OnSecondInstanceLaunch: func(options.SecondInstanceData) { a.show() }},
		Linux: &linux.Options{Icon: iconPNG, ProgramName: "cvescan"},
	})
}
