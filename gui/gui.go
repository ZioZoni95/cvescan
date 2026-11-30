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
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"cvescan/scan"
)

var sevRGBA = map[string]color.NRGBA{
	"CRITICAL": hex("#bf5af2"), "HIGH": hex("#ff453a"), "MEDIUM": hex("#ff9f0a"), "LOW": hex("#64d2ff"), "UNKNOWN": hex("#98989d"),
}

var columns = []struct {
	name string
	w    float32
	sort string // modalità di ordinamento attivata cliccando l'intestazione
}{{"Severità", 110, "severità"}, {"CVSS", 60, "CVSS"}, {"ID", 190, "ID"}, {"Tipo", 70, ""},
	{"Pacchetto", 220, "pacchetto"}, {"Installata", 160, ""}, {"Fix", 140, ""}, {"Descrizione", 560, ""}}

//go:embed icon.svg
var iconSVG []byte

// Icon è l'icona dell'applicazione (finestra, barra superiore, voce del menu desktop).
var Icon = fyne.NewStaticResource("cvescan.svg", iconSVG)

func hex(s string) color.NRGBA {
	var c color.NRGBA
	c.A = 0xff
	if len(s) == 9 {
		fmt.Sscanf(s, "#%02x%02x%02x%02x", &c.R, &c.G, &c.B, &c.A)
	} else {
		fmt.Sscanf(s, "#%02x%02x%02x", &c.R, &c.G, &c.B)
	}
	return c
}

func alpha(c color.NRGBA, a uint8) color.NRGBA { c.A = a; return c }

var (
	cardBg    = hex("#2c2c2e")
	sidebarBg = hex("#232325")
	secondary = hex("#98989d")
)

// macTheme: palette scura in stile macOS (colori di sistema, superfici grigie, accento blu, raggi ampi).
type macTheme struct{}

var macColors = map[fyne.ThemeColorName]color.Color{
	theme.ColorNameBackground: hex("#1c1c1e"), theme.ColorNameForeground: hex("#f5f5f7"),
	theme.ColorNameButton: hex("#3a3a3c"), theme.ColorNameDisabledButton: hex("#2c2c2e"),
	theme.ColorNameDisabled: secondary, theme.ColorNamePlaceHolder: hex("#7c7c80"),
	theme.ColorNamePrimary: hex("#0a84ff"), theme.ColorNameFocus: hex("#0a84ff99"),
	theme.ColorNameHover: hex("#ffffff12"), theme.ColorNamePressed: hex("#ffffff1f"),
	theme.ColorNameSelection: hex("#0a84ff4d"), theme.ColorNameInputBackground: hex("#ffffff0f"),
	theme.ColorNameInputBorder: hex("#ffffff14"), theme.ColorNameMenuBackground: hex("#2c2c2e"),
	theme.ColorNameOverlayBackground: hex("#2c2c2e"), theme.ColorNameSeparator: hex("#ffffff12"),
	theme.ColorNameScrollBar: hex("#ffffff40"), theme.ColorNameHeaderBackground: hex("#1c1c1e"),
	theme.ColorNameSuccess: hex("#30d158"), theme.ColorNameWarning: hex("#ff9f0a"),
	theme.ColorNameError: hex("#ff453a"), theme.ColorNameShadow: hex("#00000066"),
	theme.ColorNameHyperlink: hex("#0a84ff"),
}

var macSizes = map[fyne.ThemeSizeName]float32{
	theme.SizeNameText: 13, theme.SizeNameCaptionText: 11, theme.SizeNameHeadingText: 22,
	theme.SizeNameSubHeadingText: 16, theme.SizeNameInputRadius: 7, theme.SizeNameSelectionRadius: 6,
	theme.SizeNameInputBorder: 1, theme.SizeNameScrollBarSmall: 3, theme.SizeNameSeparatorThickness: 1,
}

func (macTheme) Color(n fyne.ThemeColorName, _ fyne.ThemeVariant) color.Color {
	if c, ok := macColors[n]; ok {
		return c
	}
	return theme.DefaultTheme().Color(n, theme.VariantDark)
}

func (macTheme) Size(n fyne.ThemeSizeName) float32 {
	if s, ok := macSizes[n]; ok {
		return s
	}
	return theme.DefaultTheme().Size(n)
}

func (macTheme) Font(s fyne.TextStyle) fyne.Resource     { return theme.DefaultTheme().Font(s) }
func (macTheme) Icon(n fyne.ThemeIconName) fyne.Resource { return theme.DefaultTheme().Icon(n) }

// tappable rende cliccabile qualsiasi oggetto, senza lo sfondo/hover di un bottone.
type tappable struct {
	widget.BaseWidget
	obj   fyne.CanvasObject
	onTap func()
}

func newTappable(o fyne.CanvasObject, f func()) *tappable {
	t := &tappable{obj: o, onTap: f}
	t.ExtendBaseWidget(t)
	return t
}

func (t *tappable) CreateRenderer() fyne.WidgetRenderer { return widget.NewSimpleRenderer(t.obj) }
func (t *tappable) Cursor() desktop.Cursor              { return desktop.PointerCursor }
func (t *tappable) Tapped(*fyne.PointEvent) {
	if t.onTap != nil {
		t.onTap()
	}
}

// pill: etichetta colorata arrotondata (badge di severità/stato).
func newPill() *fyne.Container {
	bg := canvas.NewRectangle(color.Transparent)
	bg.CornerRadius = 8
	t := canvas.NewText("", color.White)
	t.TextSize, t.TextStyle.Bold = 11, true
	return container.NewStack(bg, container.New(layout.NewCustomPaddedLayout(2, 2, 8, 8), t))
}

func setPill(p *fyne.Container, text string, col color.NRGBA) {
	bg, t := p.Objects[0].(*canvas.Rectangle), p.Objects[1].(*fyne.Container).Objects[0].(*canvas.Text)
	bg.FillColor, t.Text, t.Color = alpha(col, 0x33), text, col
	p.Hidden = text == ""
	p.Refresh()
}

func caption(text string) *widget.Label {
	l := widget.NewLabel(text)
	l.SizeName, l.Importance, l.Truncation = theme.SizeNameCaptionText, widget.LowImportance, fyne.TextTruncateEllipsis
	return l
}

func title(s string) string { return strings.ToUpper(s[:1]) + strings.ToLower(s[1:]) }

// splitName separa "registry/path/nome:tag" in nome breve e percorso.
func splitName(img string) (string, string) {
	if i := strings.LastIndex(img, "/"); i >= 0 {
		return img[i+1:], img[:i]
	}
	return img, "locale"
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

	list                                    *widget.List
	topStats, title, path, info, stats      *widget.Label
	status, countLbl                        *widget.Label
	stale                                   *fyne.Container
	topBar, filterBar, vulnTools, planTools *fyne.Container
	staleBox, infoRow                       *fyne.Container
	empty, content                          *fyne.Container
	emptyTitle, emptySub                    *widget.Label
	progress                                *widget.ProgressBarInfinite
	emptyBtn                                *widget.Button
	segBtns                                 []*widget.Button
	pages                                   []fyne.CanvasObject
	cardCount                               map[string]*canvas.Text
	cardBg                                  map[string]*canvas.Rectangle
	scanBtn, exportBtn, copyBtn             *widget.Button
	sortSel                                 *widget.Select
	table                                   *widget.Table
	detail, plan                            *widget.RichText
}

// Run apre la finestra principale e blocca finché non viene chiusa.
func Run(sc *scan.Scanner) error {
	a := app.NewWithID("dev.cvescan.gui")
	a.Settings().SetTheme(macTheme{})
	a.SetIcon(Icon)
	u := &ui{sc: sc, a: a, w: a.NewWindow("cvescan"), sevOn: map[string]bool{}, sortMode: scan.SortModes[0], vsel: -1}
	u.w.SetContent(u.build())
	u.w.Resize(fyne.NewSize(1440, 900))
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

func pad(t, b, l, r float32, o ...fyne.CanvasObject) *fyne.Container {
	return container.New(layout.NewCustomPaddedLayout(t, b, l, r), o...)
}

func (u *ui) build() fyne.CanvasObject {
	// barra degli strumenti
	logoImg := canvas.NewImageFromResource(Icon)
	logoImg.SetMinSize(fyne.NewSize(26, 26))
	logo := canvas.NewText("cvescan", hex("#f5f5f7"))
	logo.TextSize, logo.TextStyle.Bold = 15, true
	u.topStats = caption("")
	u.topStats.Truncation = fyne.TextTruncateOff
	scanAll := widget.NewButtonWithIcon("Scansiona tutte", theme.MediaFastForwardIcon(), func() {
		u.setStatus(fmt.Sprintf("%d immagini in coda (2 alla volta)", u.sc.StartAll()))
	})
	reload := widget.NewButtonWithIcon("Aggiorna", theme.ViewRefreshIcon(), func() {
		if err := u.sc.Refresh(); err != nil {
			dialog.ShowError(err, u.w)
		}
		u.poll()
	})
	u.topBar = container.NewHBox(logoImg, container.NewCenter(logo), container.NewCenter(u.topStats), layout.NewSpacer(), scanAll, reload)

	// sidebar: immagini locali
	isearch := widget.NewEntry()
	isearch.SetPlaceHolder("Cerca immagine")
	isearch.ActionItem = widget.NewIcon(theme.SearchIcon())
	isearch.OnChanged = func(s string) { u.iquery = s; u.filterImages() }
	u.list = widget.NewList(func() int { return len(u.images) },
		func() fyne.CanvasObject {
			name := widget.NewLabel("")
			name.Truncation = fyne.TextTruncateEllipsis
			return pad(0, 0, 0, 8, container.NewBorder(nil, nil, nil, container.NewCenter(newPill()),
				container.New(layout.NewCustomPaddedVBoxLayout(-14), name, caption(""))))
		},
		func(id widget.ListItemID, o fyne.CanvasObject) {
			if id >= len(u.images) {
				return
			}
			c := o.(*fyne.Container).Objects[0].(*fyne.Container)
			texts := c.Objects[0].(*fyne.Container)
			short, dir := splitName(u.images[id])
			texts.Objects[0].(*widget.Label).SetText(short)
			texts.Objects[1].(*widget.Label).SetText(dir)
			text, col := u.badge(u.images[id])
			setPill(c.Objects[1].(*fyne.Container).Objects[0].(*fyne.Container), text, col)
			c.Refresh() // ricalcola il layout: la larghezza del badge cambia col testo
		})
	u.list.OnSelected = func(id widget.ListItemID) {
		if id < len(u.images) {
			u.sel, u.sig, u.vsel = u.images[id], "", -1
			u.poll()
		}
	}
	section := caption("IMMAGINI LOCALI")
	section.TextStyle.Bold = true
	sidebar := container.NewStack(canvas.NewRectangle(sidebarBg),
		pad(12, 8, 10, 10, container.NewBorder(container.NewVBox(isearch, section), nil, nil, nil, u.list)))

	// intestazione dell'immagine
	u.title = widget.NewLabel("")
	u.title.SizeName, u.title.TextStyle.Bold, u.title.Truncation = theme.SizeNameHeadingText, true, fyne.TextTruncateEllipsis
	u.path, u.info, u.stats = caption(""), caption(""), caption("")
	u.stale = newPill()
	u.staleBox = container.NewCenter(u.stale)
	u.infoRow = container.NewBorder(nil, nil, u.staleBox, nil, u.info)
	u.scanBtn = widget.NewButtonWithIcon("Scansiona", theme.SearchIcon(), func() { u.sc.Start(u.sel); u.poll() })
	u.scanBtn.Importance = widget.HighImportance
	u.exportBtn = widget.NewButtonWithIcon("Esporta", theme.DocumentSaveIcon(), u.export)
	head := container.NewBorder(nil, nil, nil, container.NewCenter(container.NewHBox(u.exportBtn, u.scanBtn)),
		container.New(layout.NewCustomPaddedVBoxLayout(-12), u.title, u.path))

	// card per severità: clic = filtra
	u.cardCount, u.cardBg = map[string]*canvas.Text{}, map[string]*canvas.Rectangle{}
	var cards []fyne.CanvasObject
	for _, s := range scan.Sevs {
		s, col := s, sevRGBA[s]
		bg := canvas.NewRectangle(cardBg)
		bg.CornerRadius = 12
		name := canvas.NewText(title(s), secondary)
		name.TextSize = 12
		cnt := canvas.NewText("—", secondary)
		cnt.TextSize, cnt.TextStyle.Bold = 26, true
		dot := container.NewGridWrap(fyne.NewSize(8, 8), canvas.NewCircle(col))
		u.cardCount[s], u.cardBg[s] = cnt, bg
		cards = append(cards, newTappable(container.NewStack(bg,
			pad(10, 10, 14, 14, container.NewVBox(container.NewHBox(container.NewCenter(dot), name), cnt))),
			func() { u.sevOn[s] = !u.sevOn[s]; u.applyFilters() }))
	}
	header := container.NewVBox(head, u.infoRow,
		container.NewGridWithColumns(len(cards), cards...), u.stats)

	// tabella vulnerabilità + dettaglio
	vsearch := widget.NewEntry()
	vsearch.SetPlaceHolder("Cerca CVE, pacchetto, testo")
	vsearch.ActionItem = widget.NewIcon(theme.SearchIcon())
	vsearch.OnChanged = func(s string) { u.vquery = s; u.applyFilters() }
	fix := widget.NewCheck("Solo con fix", func(b bool) { u.fixable = b; u.applyFilters() })
	u.sortSel = widget.NewSelect(scan.SortModes, func(s string) { u.sortMode = s; u.applyFilters() })
	u.sortSel.Selected = u.sortMode // senza callback: la tabella non esiste ancora
	u.countLbl = caption("")
	u.countLbl.Truncation = fyne.TextTruncateOff
	u.vulnTools = container.NewHBox(container.NewGridWrap(fyne.NewSize(280, vsearch.MinSize().Height), vsearch),
		fix, u.sortSel, container.NewCenter(u.countLbl))

	u.table = widget.NewTableWithHeaders(
		func() (int, int) { return len(u.rows), len(columns) },
		func() fyne.CanvasObject {
			l := widget.NewLabel("")
			l.Truncation = fyne.TextTruncateEllipsis
			return container.NewStack(l, container.NewBorder(nil, nil, container.NewCenter(newPill()), nil))
		},
		u.updateCell)
	u.table.ShowHeaderColumn = false
	u.table.CreateHeader = func() fyne.CanvasObject {
		l := caption("")
		l.TextStyle.Bold = true
		return newTappable(l, nil)
	}
	u.table.UpdateHeader = func(id widget.TableCellID, o fyne.CanvasObject) {
		t, c := o.(*tappable), columns[id.Col]
		l := t.obj.(*widget.Label)
		l.Importance, t.onTap = widget.LowImportance, nil
		text := c.name
		if c.sort != "" {
			t.onTap = func() { u.sortSel.SetSelected(c.sort) }
			if c.sort == u.sortMode {
				text, l.Importance = c.name+" ↓", widget.HighImportance
			}
		}
		l.SetText(text)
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
	detailBg := canvas.NewRectangle(cardBg)
	detailBg.CornerRadius = 12
	split := container.NewHSplit(u.table, pad(0, 0, 8, 0, container.NewStack(detailBg, pad(6, 6, 8, 8, container.NewVScroll(u.detail)))))
	split.Offset = 0.64

	// piano di correzione
	u.plan = widget.NewRichTextFromMarkdown("")
	u.copyBtn = widget.NewButtonWithIcon("Copia piano", theme.ContentCopyIcon(), func() {
		if st := u.sc.State(u.sel); st.Result != nil {
			u.a.Clipboard().SetContent(strings.Join(scan.FixPlan(st.Result), "\n"))
			u.setStatus("Piano di correzione copiato negli appunti")
		}
	})
	u.planTools = container.NewHBox(u.copyBtn)
	planBg := canvas.NewRectangle(cardBg)
	planBg.CornerRadius = 12
	planPage := container.NewStack(planBg, pad(6, 6, 10, 10, container.NewScroll(u.plan)))

	// controllo segmentato al posto delle schede
	u.pages = []fyne.CanvasObject{split, planPage}
	for i, n := range []string{"Vulnerabilità", "Piano di correzione"} {
		i := i
		u.segBtns = append(u.segBtns, widget.NewButton(n, func() { u.showTab(i) }))
	}
	segBg := canvas.NewRectangle(hex("#ffffff0f"))
	segBg.CornerRadius = 8
	seg := container.NewStack(segBg, pad(-2, -2, -2, -2, container.NewHBox(u.segBtns[0], u.segBtns[1])))
	u.filterBar = container.NewHBox(seg, layout.NewSpacer(), u.vulnTools, u.planTools)
	u.showTab(0)

	// stato vuoto (non scansionata / in corso / errore) al posto della tabella
	u.emptyTitle = widget.NewLabel("")
	u.emptyTitle.SizeName, u.emptyTitle.TextStyle.Bold, u.emptyTitle.Alignment = theme.SizeNameSubHeadingText, true, fyne.TextAlignCenter
	u.emptySub = caption("")
	u.emptySub.Alignment, u.emptySub.Truncation = fyne.TextAlignCenter, fyne.TextTruncateOff
	u.progress = widget.NewProgressBarInfinite()
	u.progress.Stop()
	u.emptyBtn = widget.NewButtonWithIcon("Scansiona ora", theme.SearchIcon(), func() { u.sc.Start(u.sel); u.poll() })
	u.emptyBtn.Importance = widget.HighImportance
	u.empty = container.NewCenter(container.NewVBox(u.emptyTitle, u.emptySub,
		container.NewCenter(container.NewGridWrap(fyne.NewSize(280, 6), u.progress)), container.NewCenter(u.emptyBtn)))
	u.content = container.NewStack(u.pages...)

	main := pad(14, 6, 20, 20, container.NewBorder(
		container.NewVBox(header, pad(8, 4, 0, 0, u.filterBar)), nil, nil, nil, container.NewStack(u.content, u.empty)))

	body := container.NewHSplit(sidebar, main)
	body.Offset = 0.24
	u.status = caption("Pronto")
	toolbar := container.NewVBox(pad(2, 2, 14, 10, u.topBar), widget.NewSeparator())
	statusBar := container.NewVBox(widget.NewSeparator(), pad(-4, -4, 14, 14, u.status))
	return container.NewBorder(toolbar, statusBar, nil, nil, body)
}

func (u *ui) showTab(i int) {
	for j, b := range u.segBtns {
		b.Importance = widget.LowImportance
		u.pages[j].Hide()
		if j == i {
			b.Importance = widget.MediumImportance
			u.pages[j].Show()
		}
		b.Refresh()
	}
	u.vulnTools.Hidden, u.planTools.Hidden = i != 0, i != 1
	u.filterBar.Refresh()
}

func (u *ui) setEmpty(title, sub string) {
	u.emptyTitle.SetText(title)
	u.emptySub.SetText(sub)
	u.content.Hide()
	u.empty.Show()
	u.empty.Refresh()
}

func (u *ui) badge(img string) (string, color.NRGBA) {
	st := u.sc.State(img)
	switch {
	case st.Scanning:
		return "scansione…", sevRGBA["MEDIUM"]
	case st.Err != nil || (st.Result != nil && st.Result.Info.Packages == 0):
		return "errore", sevRGBA["HIGH"]
	case st.Result == nil:
		return "", secondary
	}
	s := st.Result.Stats()
	pre := ""
	if st.Stale {
		pre = "↻ "
	}
	for _, sev := range scan.Sevs { // colore della severità peggiore presente
		if s.BySev[sev] > 0 {
			return fmt.Sprintf("%s%d", pre, s.CVEs), sevRGBA[sev]
		}
	}
	return pre + "✓", hex("#30d158")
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
	short, dir := splitName(u.sel)
	u.title.SetText(short)
	u.path.SetText(dir)
	setPill(u.stale, "", secondary)
	u.scanBtn.Enable()
	u.scanBtn.SetText("Scansiona")
	u.exportBtn.Disable()
	u.copyBtn.Disable()
	u.progress.Stop()
	u.progress.Hide()
	u.emptyBtn.Show()
	switch {
	case u.sel == "":
		u.title.SetText("Nessuna immagine selezionata")
		u.info.SetText("")
		u.setEmpty("Nessuna immagine", "Scegli un'immagine dall'elenco a sinistra.")
		u.emptyBtn.Hide()
	case st.Scanning:
		setPill(u.stale, "Scansione in corso", sevRGBA["MEDIUM"])
		u.info.SetText("")
		u.scanBtn.Disable()
		u.setStatus("Scansione di " + u.sel + ": " + st.Status)
		u.setEmpty("Scansione in corso", st.Status)
		u.emptyBtn.Hide()
		u.progress.Show()
		u.progress.Start()
	case st.Err != nil:
		setPill(u.stale, "Errore", sevRGBA["HIGH"])
		u.info.SetText(st.Err.Error())
		u.setEmpty("Scansione non riuscita", st.Err.Error())
		u.emptyBtn.SetText("Riprova")
	case st.Result == nil:
		u.info.SetText("Mai scansionata")
		u.setEmpty("Immagine non ancora analizzata", "Estrae i pacchetti dall'immagine e li confronta con il database OSV.")
		u.emptyBtn.SetText("Scansiona ora")
	default:
		u.empty.Hide()
		u.content.Show()
		in := st.Result.Info
		u.info.SetText(fmt.Sprintf("%s  ·  %s  ·  %d pacchetti  ·  scansionata %s",
			in.OS, strings.Join(in.Ecosystems, ", "), in.Packages, in.Time))
		u.scanBtn.SetText("Riscansiona")
		u.exportBtn.Enable()
		u.copyBtn.Enable()
		if st.Stale {
			setPill(u.stale, "↻ immagine ricostruita: risultati da aggiornare", sevRGBA["MEDIUM"])
		}
		u.setStatus("Pronto")
	}
	u.staleBox.Hidden = u.stale.Hidden
	u.infoRow.Refresh() // il badge cambia larghezza: ricalcola il layout della riga
	if st.Result != nil {
		s := st.Result.Stats()
		for _, sev := range scan.Sevs {
			u.cardCount[sev].Text, u.cardCount[sev].Color = fmt.Sprint(s.BySev[sev]), hex("#f5f5f7")
		}
		u.stats.SetText(fmt.Sprintf("%d CVE  ·  %d con fix  ·  %d senza fix  ·  %d occorrenze per pacchetto (conteggio Harbor/Trivy)",
			s.CVEs, s.Fixable, s.CVEs-s.Fixable, s.Occurrences))
		u.plan.ParseMarkdown("```\n" + strings.Join(scan.FixPlan(st.Result), "\n") + "\n```")
	} else {
		for _, sev := range scan.Sevs {
			u.cardCount[sev].Text, u.cardCount[sev].Color = "—", secondary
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
		bg.FillColor, bg.StrokeWidth = cardBg, 0
		if u.sevOn[s] {
			bg.FillColor, bg.StrokeColor, bg.StrokeWidth = alpha(sevRGBA[s], 0x2e), sevRGBA[s], 1.5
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
	c := o.(*fyne.Container)
	l, pillBox := c.Objects[0].(*widget.Label), c.Objects[1].(*fyne.Container)
	if id.Row >= len(u.rows) {
		return
	}
	v := u.rows[id.Row]
	l.Importance, l.TextStyle = widget.MediumImportance, fyne.TextStyle{}
	l.Show()
	pillBox.Hide()
	switch id.Col {
	case 0:
		l.Hide()
		pillBox.Show()
		setPill(pillBox.Objects[0].(*fyne.Container).Objects[0].(*fyne.Container), title(v.Sev), sevRGBA[v.Sev])
		pillBox.Refresh()
		return
	case 1:
		l.Text = ""
		if v.Score > 0 {
			l.Text = fmt.Sprintf("%.1f", v.Score)
		}
	case 2:
		l.Text, l.TextStyle.Monospace = v.ID, true
	case 3:
		l.Text, l.Importance = strings.ToLower(strings.Split(v.Eco, ":")[0]), widget.LowImportance
	case 4:
		l.Text = v.Pkg
	case 5:
		l.Text, l.Importance = v.Ver, widget.LowImportance
	case 6:
		l.Text, l.Importance = "—", widget.LowImportance
		if v.Fixed != "" {
			l.Text, l.Importance = v.Fixed, widget.SuccessImportance
		}
	case 7:
		l.Text, l.Importance = v.Summary, widget.LowImportance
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
