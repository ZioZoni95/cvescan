//go:build gui

// Package gui è l'interfaccia desktop di cvescan (Fyne). Compilata solo con -tags gui perché richiede CGO.
package gui

import (
	_ "embed"
	"fmt"
	"image/color"
	"net/url"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"cvescan/scan"
)

var sevRGBA = map[string]color.NRGBA{
	"CRITICAL": {0xd9, 0x46, 0xef, 0xff}, "HIGH": {0xef, 0x44, 0x44, 0xff}, "MEDIUM": {0xf5, 0x9e, 0x0b, 0xff},
	"LOW": {0x38, 0xbd, 0xf8, 0xff}, "UNKNOWN": {0x9c, 0xa3, 0xaf, 0xff},
}

var sevImportance = map[string]widget.Importance{
	"CRITICAL": widget.DangerImportance, "HIGH": widget.DangerImportance, "MEDIUM": widget.WarningImportance,
	"LOW": widget.HighImportance, "UNKNOWN": widget.LowImportance,
}

var columns = []struct {
	name string
	w    float32
	sort string // modalità di ordinamento attivata cliccando l'intestazione
}{{"SEVERITY", 110, "severità"}, {"CVSS", 60, "CVSS"}, {"ID", 200, "ID"}, {"TIPO", 70, ""},
	{"PACKAGE", 240, "pacchetto"}, {"INSTALLED", 170, ""}, {"FIXED", 150, ""}, {"SUMMARY", 560, ""}}

//go:embed icon.svg
var iconSVG []byte

// Icon è l'icona dell'applicazione (finestra, barra superiore, voce del menu desktop).
var Icon = fyne.NewStaticResource("cvescan.svg", iconSVG)

// darkTheme forza la variante scura del tema di default.
type darkTheme struct{ fyne.Theme }

func (t darkTheme) Color(n fyne.ThemeColorName, _ fyne.ThemeVariant) color.Color {
	return t.Theme.Color(n, theme.VariantDark)
}

type ui struct {
	sc     *scan.Scanner
	a      fyne.App
	w      fyne.Window
	images []string
	iquery string
	sel    string
	sig    string // firma dello stato dell'immagine selezionata: se cambia si ridisegna

	sevOn    map[string]bool // filtro severità (vuoto = tutte)
	fixable  bool
	vquery   string
	sortMode string
	rows     []scan.Vuln
	vsel     int

	list                                        *widget.List
	topStats, title, info, stale, stats, status *widget.Label
	countLbl                                    *widget.Label
	topBar, filterBar                           *fyne.Container
	tabs                                        *container.AppTabs
	cardCount                                   map[string]*canvas.Text
	cardBg                                      map[string]*canvas.Rectangle
	scanBtn, exportBtn, copyBtn                 *widget.Button
	sortSel                                     *widget.Select
	table                                       *widget.Table
	detail, plan                                *widget.RichText
}

// Run apre la finestra principale e blocca finché non viene chiusa.
func Run(sc *scan.Scanner) error {
	a := app.NewWithID("dev.cvescan.gui")
	a.Settings().SetTheme(darkTheme{theme.DefaultTheme()})
	a.SetIcon(Icon)
	u := &ui{sc: sc, a: a, w: a.NewWindow("cvescan"), sevOn: map[string]bool{}, sortMode: scan.SortModes[0], vsel: -1}
	u.w.SetContent(u.build())
	u.w.Resize(fyne.NewSize(1500, 950))
	u.filterImages()
	if len(u.images) > 0 {
		u.list.Select(0)
	}
	go func() {
		for range time.Tick(700 * time.Millisecond) {
			fyne.Do(u.poll)
		}
	}()
	u.w.ShowAndRun()
	return nil
}

func bold(text string) *widget.Label {
	l := widget.NewLabel(text)
	l.TextStyle.Bold = true
	return l
}

func (u *ui) build() fyne.CanvasObject {
	// barra superiore
	logo := canvas.NewText("cvescan", sevRGBA["LOW"])
	logoImg := canvas.NewImageFromResource(Icon)
	logoImg.SetMinSize(fyne.NewSize(30, 30))
	logo.TextSize, logo.TextStyle.Bold = 20, true
	u.topStats = widget.NewLabel("")
	scanAll := widget.NewButtonWithIcon("Scansiona tutte", theme.MediaFastForwardIcon(), func() {
		u.setStatus(fmt.Sprintf("%d immagini in coda (2 alla volta)", u.sc.StartAll()))
	})
	reload := widget.NewButtonWithIcon("Aggiorna elenco", theme.ViewRefreshIcon(), func() {
		if err := u.sc.Refresh(); err != nil {
			dialog.ShowError(err, u.w)
		}
		u.poll()
	})
	u.topBar = container.NewHBox(logoImg, logo, layout.NewSpacer(), u.topStats, scanAll, reload)

	// elenco immagini
	isearch := widget.NewEntry()
	isearch.SetPlaceHolder("Cerca immagine…")
	isearch.OnChanged = func(s string) { u.iquery = s; u.filterImages() }
	u.list = widget.NewList(func() int { return len(u.images) },
		func() fyne.CanvasObject {
			name := widget.NewLabel("")
			name.Truncation = fyne.TextTruncateEllipsis
			return container.NewBorder(nil, nil, nil, widget.NewLabel(""), name)
		},
		func(id widget.ListItemID, o fyne.CanvasObject) {
			if id >= len(u.images) {
				return
			}
			c := o.(*fyne.Container)
			name, badge := c.Objects[0].(*widget.Label), c.Objects[1].(*widget.Label)
			name.SetText(u.images[id])
			text, imp := u.badge(u.images[id])
			badge.Text, badge.Importance = text, imp
			badge.TextStyle.Bold = imp == widget.DangerImportance
			c.Refresh() // ricalcola il layout: la larghezza del badge cambia col testo
		})
	u.list.OnSelected = func(id widget.ListItemID) {
		if id < len(u.images) {
			u.sel, u.sig, u.vsel = u.images[id], "", -1
			u.poll()
		}
	}
	sidebar := container.NewBorder(isearch, nil, nil, nil, u.list)

	// intestazione dell'immagine
	u.title = bold("")
	u.title.Truncation = fyne.TextTruncateEllipsis
	u.info = widget.NewLabel("")
	u.info.Wrapping = fyne.TextWrapWord
	u.stale = widget.NewLabel("")
	u.stale.Importance = widget.WarningImportance
	u.stats = widget.NewLabel("")
	u.scanBtn = widget.NewButtonWithIcon("Scansiona", theme.SearchIcon(), func() { u.sc.Start(u.sel); u.poll() })
	u.scanBtn.Importance = widget.HighImportance
	u.exportBtn = widget.NewButtonWithIcon("Esporta JSON + piano", theme.DocumentSaveIcon(), u.export)
	head := container.NewBorder(nil, nil, nil, container.NewHBox(u.scanBtn, u.exportBtn), u.title)

	// card per severità: clic = filtra
	u.cardCount, u.cardBg = map[string]*canvas.Text{}, map[string]*canvas.Rectangle{}
	var cards []fyne.CanvasObject
	for _, s := range scan.Sevs {
		s, col := s, sevRGBA[s]
		bg := canvas.NewRectangle(color.NRGBA{col.R, col.G, col.B, 0x26})
		bg.CornerRadius, bg.StrokeColor = 10, col
		name := canvas.NewText(s, col)
		name.TextSize, name.TextStyle.Bold = 12, true
		cnt := canvas.NewText("–", col)
		cnt.TextSize, cnt.TextStyle.Bold = 30, true
		btn := widget.NewButton("", func() {
			u.sevOn[s] = !u.sevOn[s]
			u.applyFilters()
		})
		btn.Importance = widget.LowImportance
		u.cardCount[s], u.cardBg[s] = cnt, bg
		cards = append(cards, container.NewStack(bg, btn, container.NewPadded(container.NewVBox(name, cnt))))
	}
	header := container.NewVBox(head, u.info, u.stale, container.NewGridWithColumns(len(cards), cards...), u.stats)

	// tabella vulnerabilità + dettaglio
	vsearch := widget.NewEntry()
	vsearch.SetPlaceHolder("Cerca CVE, pacchetto, testo…")
	vsearch.OnChanged = func(s string) { u.vquery = s; u.applyFilters() }
	fix := widget.NewCheck("Solo con fix", func(b bool) { u.fixable = b; u.applyFilters() })
	u.sortSel = widget.NewSelect(scan.SortModes, func(s string) { u.sortMode = s; u.applyFilters() })
	u.sortSel.Selected = u.sortMode // senza callback: la tabella non esiste ancora
	u.countLbl = widget.NewLabel("")
	u.filterBar = container.NewBorder(nil, nil, nil,
		container.NewHBox(fix, widget.NewLabel("Ordina:"), u.sortSel, u.countLbl), vsearch)

	u.table = widget.NewTableWithHeaders(
		func() (int, int) { return len(u.rows), len(columns) },
		func() fyne.CanvasObject {
			l := widget.NewLabel("")
			l.Truncation = fyne.TextTruncateEllipsis
			return l
		},
		u.updateCell)
	u.table.ShowHeaderColumn = false
	u.table.CreateHeader = func() fyne.CanvasObject { return widget.NewButton("", nil) }
	u.table.UpdateHeader = func(id widget.TableCellID, o fyne.CanvasObject) {
		b, c := o.(*widget.Button), columns[id.Col]
		b.SetText(c.name)
		b.Importance = widget.LowImportance
		if c.sort != "" {
			b.OnTapped = func() { u.sortSel.SetSelected(c.sort) }
			if c.sort == u.sortMode {
				b.SetText(c.name + " ▾")
			}
		}
	}
	for i, c := range columns {
		u.table.SetColumnWidth(i, c.w)
	}
	u.table.OnSelected = func(id widget.TableCellID) {
		u.vsel = id.Row
		u.showDetail()
	}
	u.detail = widget.NewRichTextFromMarkdown("")
	u.detail.Wrapping = fyne.TextWrapWord
	split := container.NewHSplit(u.table, container.NewVScroll(u.detail))
	split.Offset = 0.68
	vulnTab := container.NewBorder(u.filterBar, nil, nil, nil, split)

	// piano di correzione
	u.plan = widget.NewRichTextFromMarkdown("")
	u.copyBtn = widget.NewButtonWithIcon("Copia piano", theme.ContentCopyIcon(), func() {
		if st := u.sc.State(u.sel); st.Result != nil {
			u.a.Clipboard().SetContent(strings.Join(scan.FixPlan(st.Result), "\n"))
			u.setStatus("Piano di correzione copiato negli appunti")
		}
	})
	planTab := container.NewBorder(container.NewHBox(u.copyBtn), nil, nil, nil, container.NewScroll(u.plan))

	u.tabs = container.NewAppTabs(
		container.NewTabItemWithIcon("Vulnerabilità", theme.WarningIcon(), vulnTab),
		container.NewTabItemWithIcon("Piano di correzione", theme.ConfirmIcon(), planTab))
	main := container.NewBorder(container.NewPadded(header), nil, nil, nil, u.tabs)

	body := container.NewHSplit(sidebar, main)
	body.Offset = 0.24
	u.status = widget.NewLabel("Pronto")
	return container.NewBorder(container.NewPadded(u.topBar), u.status, nil, nil, body)
}

func (u *ui) badge(img string) (string, widget.Importance) {
	st := u.sc.State(img)
	switch {
	case st.Scanning:
		return "⟳ in corso", widget.WarningImportance
	case st.Err != nil || (st.Result != nil && st.Result.Info.Packages == 0):
		return "!", widget.DangerImportance
	case st.Result == nil:
		return "·", widget.LowImportance
	}
	s := st.Result.Stats()
	pre := ""
	if st.Stale {
		pre = "↻ "
	}
	if c, h := s.BySev["CRITICAL"], s.BySev["HIGH"]; c+h > 0 {
		return fmt.Sprintf("%s%dC %dH", pre, c, h), widget.DangerImportance
	}
	return pre + "✓", widget.SuccessImportance
}

func (u *ui) setStatus(m string) { u.status.SetText(m) }

func (u *ui) filterImages() {
	q := strings.ToLower(u.iquery)
	u.images = u.images[:0]
	for _, i := range u.sc.Images() {
		if q == "" || strings.Contains(strings.ToLower(i), q) {
			u.images = append(u.images, i)
		}
	}
	u.list.Refresh()
}

// poll aggiorna elenco e contatori; ridisegna l'immagine selezionata solo se il suo stato è cambiato.
func (u *ui) poll() {
	u.filterImages()
	total, scanned, running, stale := u.sc.Counts()
	t := fmt.Sprintf("%d immagini · %d scansionate", total, scanned)
	if running > 0 {
		t += fmt.Sprintf(" · %d in corso", running)
	}
	if stale > 0 {
		t += fmt.Sprintf(" · %d obsolete", stale)
	}
	if t != u.topStats.Text {
		u.topStats.SetText(t)
		u.topBar.Refresh()
	}
	st := u.sc.State(u.sel)
	sig := fmt.Sprintf("%s|%v|%s|%p|%v|%v", u.sel, st.Scanning, st.Status, st.Result, st.Err, st.Stale)
	if sig == u.sig {
		return
	}
	u.sig = sig
	u.showImage(st)
}

func (u *ui) showImage(st scan.State) {
	u.title.SetText(u.sel)
	u.stale.Hide()
	u.scanBtn.Enable()
	u.scanBtn.SetText("Scansiona")
	u.exportBtn.Disable()
	u.copyBtn.Disable()
	switch {
	case u.sel == "":
		u.info.SetText("Nessuna immagine selezionata")
	case st.Scanning:
		u.info.SetText("⟳ " + st.Status)
		u.scanBtn.Disable()
		u.setStatus("Scansione di " + u.sel + ": " + st.Status)
	case st.Err != nil:
		u.info.SetText("Errore: " + st.Err.Error())
	case st.Result == nil:
		u.info.SetText("Non ancora scansionata: premi «Scansiona».")
	default:
		in := st.Result.Info
		u.info.SetText(fmt.Sprintf("OS: %s    ecosystem: %s    pacchetti: %d    scansione: %s",
			in.OS, strings.Join(in.Ecosystems, ", "), in.Packages, in.Time))
		u.scanBtn.SetText("Riscansiona")
		u.exportBtn.Enable()
		u.copyBtn.Enable()
		if st.Stale {
			u.stale.SetText("↻ L'immagine è stata ricostruita dopo questa scansione: i risultati potrebbero non essere aggiornati.")
			u.stale.Show()
		}
		if !st.Scanning {
			u.setStatus("Pronto")
		}
	}
	if st.Result != nil {
		s := st.Result.Stats()
		for _, sev := range scan.Sevs {
			u.cardCount[sev].Text = fmt.Sprint(s.BySev[sev])
		}
		u.stats.SetText(fmt.Sprintf("CVE: %d    con fix: %d    senza fix: %d    occorrenze per pacchetto: %d (il conteggio di Harbor/Trivy)",
			s.CVEs, s.Fixable, s.CVEs-s.Fixable, s.Occurrences))
		lines := scan.FixPlan(st.Result)
		u.plan.ParseMarkdown("```\n" + strings.Join(lines, "\n") + "\n```")
	} else {
		for _, sev := range scan.Sevs {
			u.cardCount[sev].Text = "–"
		}
		u.stats.SetText("")
		u.plan.ParseMarkdown("")
	}
	for _, c := range u.cardCount {
		c.Refresh()
	}
	u.applyFilters()
}

func (u *ui) applyFilters() {
	for s, bg := range u.cardBg {
		bg.StrokeWidth = 0
		if u.sevOn[s] {
			bg.StrokeWidth = 2
		}
		bg.Refresh()
	}
	u.rows = u.rows[:0]
	st := u.sc.State(u.sel)
	any := false
	for _, on := range u.sevOn {
		any = any || on
	}
	if st.Result != nil {
		q := strings.ToLower(u.vquery)
		for _, v := range st.Result.Vulns {
			if (any && !u.sevOn[v.Sev]) || (u.fixable && v.Fixed == "") {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(v.ID+" "+v.Pkg+" "+strings.Join(v.Aliases, " ")+" "+v.Summary), q) {
				continue
			}
			u.rows = append(u.rows, v)
		}
	}
	scan.SortVulns(u.rows, u.sortMode)
	u.countLbl.SetText(fmt.Sprintf("%d righe", len(u.rows)))
	u.filterBar.Refresh()
	u.table.UnselectAll()
	u.vsel = -1
	u.table.Refresh()
	u.showDetail()
}

func (u *ui) updateCell(id widget.TableCellID, o fyne.CanvasObject) {
	l := o.(*widget.Label)
	if id.Row >= len(u.rows) {
		return
	}
	v := u.rows[id.Row]
	l.Importance, l.TextStyle = widget.MediumImportance, fyne.TextStyle{}
	switch id.Col {
	case 0:
		l.Text, l.Importance = "● "+v.Sev, sevImportance[v.Sev]
		l.TextStyle.Bold = v.Sev == "CRITICAL"
	case 1:
		l.Text = ""
		if v.Score > 0 {
			l.Text = fmt.Sprintf("%.1f", v.Score)
		}
	case 2:
		l.Text = v.ID
	case 3:
		l.Text = strings.ToLower(strings.Split(v.Eco, ":")[0])
	case 4:
		l.Text = v.Pkg
	case 5:
		l.Text = v.Ver
	case 6:
		l.Text = "-"
		if v.Fixed != "" {
			l.Text, l.Importance = v.Fixed, widget.SuccessImportance
		}
	case 7:
		l.Text = v.Summary
	}
	l.Refresh()
}

func (u *ui) showDetail() {
	if u.vsel < 0 || u.vsel >= len(u.rows) {
		u.detail.ParseMarkdown("*Seleziona una vulnerabilità per vederne il dettaglio.*")
		return
	}
	v := u.rows[u.vsel]
	score := ""
	if v.Score > 0 {
		score = fmt.Sprintf(" (CVSS %.1f)", v.Score)
	}
	fix := "nessun fix disponibile"
	if v.Fixed != "" {
		fix = "`" + v.Fixed + "`"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n**Severità:** %s%s\n\n**Pacchetto:** `%s` %s (%s)\n\n**Fix:** %s\n\n**Trovato in:** %s\n\n**Alias:** %s\n\n---\n\n",
		v.ID, v.Sev, score, v.Pkg, v.Ver, v.Eco, fix, strings.Join(v.Where, ", "), strings.Join(v.Aliases, ", "))
	text := v.Details
	if text == "" {
		text = v.Summary
	}
	b.WriteString(text + "\n\n### Riferimenti\n\n")
	for _, r := range v.Refs {
		if p, err := url.Parse(r); err == nil && (p.Scheme == "https" || p.Scheme == "http") {
			fmt.Fprintf(&b, "- [%s](%s)\n", r, r)
		}
	}
	u.detail.ParseMarkdown(b.String())
}

func (u *ui) export() {
	st := u.sc.State(u.sel)
	if st.Result == nil {
		return
	}
	d := dialog.NewFileSave(func(wc fyne.URIWriteCloser, err error) {
		if err != nil || wc == nil {
			return
		}
		p := wc.URI().Path()
		wc.Close()
		j, plan, err := scan.Export(st.Result, strings.TrimSuffix(p, ".json"))
		if err != nil {
			dialog.ShowError(err, u.w)
			return
		}
		u.setStatus("Esportati " + j + " e " + plan)
	}, u.w)
	d.SetFileName("cvescan-" + scan.SafeName(u.sel) + ".json")
	d.Show()
}
