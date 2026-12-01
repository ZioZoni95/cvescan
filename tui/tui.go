// Package tui è l'interfaccia da terminale di cvescan (Bubble Tea + Lip Gloss).
package tui

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"cvescan/scan"
)

var (
	sevColor = map[string]lipgloss.Color{"CRITICAL": "13", "HIGH": "9", "MEDIUM": "11", "LOW": "14", "UNKNOWN": "7"}
	green    = lipgloss.Color("10")
	dim      = lipgloss.NewStyle().Faint(true)
	bold     = lipgloss.NewStyle().Bold(true)
	spin     = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	helpText = []string{
		"Navigazione",
		"  Tab / ←→ / h l     cambia pannello",
		"  ↑↓ / j k           muovi       PgUp/PgDn  pagina",
		"  g / G              inizio / fine",
		"  mouse              clic seleziona, doppio clic scansiona, rotella scorre",
		"",
		"Scansione",
		"  Invio              scansiona l'immagine (o entra nel pannello successivo)",
		"  r                  riscansiona        A   scansiona tutte (mai fatte o obsolete)",
		"  u                  ricarica l'elenco delle immagini",
		"",
		"Filtri e viste",
		"  /                  cerca (nel pannello immagini o vulnerabilità)   Esc annulla",
		"  s                  severità minima    f   solo con fix",
		"  o                  ordinamento: severità → CVSS → pacchetto → ID",
		"  x                  piano di correzione  e  esporta JSON + piano",
		"",
		"  ?  chiudi questo aiuto        q  esci",
	}
	cols = []struct {
		name string
		w    int
	}{{"SEVERITY", 11}, {"CVSS", 6}, {"ID", 25}, {"TIPO", 8}, {"PACKAGE", 24}, {"INSTALLED", 19}, {"FIXED", 19}}
)

func sevStyle(s string) lipgloss.Style {
	st := lipgloss.NewStyle().Foreground(sevColor[s])
	if s == "CRITICAL" {
		st = st.Bold(true)
	}
	return st
}

// fit tronca (con …) o allunga con spazi una stringa, anche con sequenze ANSI, alla larghezza w.
func fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	s = ansi.Truncate(s, w, "…")
	return s + strings.Repeat(" ", max(0, w-ansi.StringWidth(s)))
}

// box disegna un riquadro w×h con titolo nel bordo superiore; restituisce le righe.
func box(title string, lines []string, w, h int, focused bool) []string {
	b := lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	if focused {
		b = lipgloss.NewStyle().Foreground(green).Bold(true)
	}
	t := ansi.Truncate(" "+title+" ", w-4, "…")
	out := []string{b.Render("╭─" + t + strings.Repeat("─", max(0, w-3-ansi.StringWidth(t))) + "╮")}
	for i := 0; i < h-2; i++ {
		l := ""
		if i < len(lines) {
			l = lines[i]
		}
		out = append(out, b.Render("│")+" "+fit(l, w-4)+" "+b.Render("│"))
	}
	return append(out, b.Render("╰"+strings.Repeat("─", max(0, w-2))+"╯"))
}

type rect struct{ x, y, w, h int }

func (r rect) has(x, y int) bool { return x >= r.x && x < r.x+r.w && y >= r.y && y < r.y+r.h }

type tickMsg struct{}

func tick() tea.Cmd {
	return tea.Tick(150*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
}

type model struct {
	sc                              *scan.Scanner
	w, h, focus, tick               int
	isel, itop, vsel, vtop, dscroll int
	minSev, sortMode                int
	fixable, showPlan, help         bool
	iquery, vquery, msg             string
	typing                          *string // buffer di ricerca mentre si digita
	typingImages                    bool
	lastClick                       time.Time
	lastClickRow                    int
}

// Run avvia la TUI; first (opzionale) viene selezionata e scansionata subito.
func Run(sc *scan.Scanner, first string) error {
	m := &model{sc: sc, minSev: len(scan.Sevs) - 1}
	if first != "" {
		sc.AddImage(first)
		sc.Start(first)
		for i, img := range m.images() {
			if img == first {
				m.isel = i
			}
		}
	}
	_, err := tea.NewProgram(m, tea.WithAltScreen(), tea.WithMouseCellMotion()).Run()
	return err
}

func (m *model) Init() tea.Cmd { return tick() }

func (m *model) images() []string {
	all := m.sc.Images()
	if m.iquery == "" {
		return all
	}
	var out []string
	for _, i := range all {
		if strings.Contains(strings.ToLower(i), strings.ToLower(m.iquery)) {
			out = append(out, i)
		}
	}
	return out
}

func (m *model) image() string {
	imgs := m.images()
	if len(imgs) == 0 {
		return ""
	}
	m.isel = max(0, min(m.isel, len(imgs)-1))
	return imgs[m.isel]
}

func (m *model) rows() []scan.Vuln {
	st := m.sc.State(m.image())
	if st.Result == nil {
		return nil
	}
	q := strings.ToLower(m.vquery)
	var out []scan.Vuln
	for _, v := range st.Result.Vulns {
		if v.Ignored != nil || scan.SevIndex(v.Sev) > m.minSev || (m.fixable && v.Fixed == "") {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(v.ID+" "+v.Pkg+" "+strings.Join(v.Aliases, " ")+" "+v.Summary), q) {
			continue
		}
		out = append(out, v)
	}
	scan.SortVulns(out, scan.SortModes[m.sortMode])
	return out
}

func (m *model) layout() (img, sum, vul, det rect) {
	body := m.h - 2 // header + footer
	lw := max(34, m.w/4)
	rw, sh := m.w-lw, 10
	dh := max(8, (body-sh)*2/5)
	return rect{0, 1, lw, body}, rect{lw, 1, rw, sh}, rect{lw, 1 + sh, rw, body - sh - dh}, rect{lw, 1 + body - dh, rw, dh}
}

// ---------- update ----------

func (m *model) move(d int) {
	switch m.focus {
	case 0:
		m.isel = max(0, min(m.isel+d, len(m.images())-1))
		m.vsel, m.vtop, m.dscroll = 0, 0, 0
	case 1:
		m.vsel, m.dscroll = max(0, min(m.vsel+d, len(m.rows())-1)), 0
	default:
		m.dscroll = max(0, m.dscroll+d)
	}
}

func (m *model) activate() {
	if m.focus == 0 {
		if st := m.sc.State(m.image()); st.Result == nil && !st.Scanning {
			m.sc.Start(m.image())
			return
		}
	}
	m.focus = min(m.focus+1, 2)
}

func (m *model) export() {
	st := m.sc.State(m.image())
	if st.Result == nil {
		m.msg = "Niente da esportare: scansiona prima l'immagine"
		return
	}
	j, p, err := scan.Export(st.Result, "cvescan-"+scan.SafeName(m.image()))
	if err != nil {
		m.msg = "Errore export: " + err.Error()
		return
	}
	abs, _ := filepath.Abs(j)
	m.msg = "Esportati " + abs + " e " + p
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case tickMsg:
		m.tick++
		return m, tick()
	case tea.MouseMsg:
		m.mouse(msg)
	case tea.KeyMsg:
		return m, m.key(msg)
	}
	return m, nil
}

func (m *model) mouse(e tea.MouseMsg) {
	if e.Action != tea.MouseActionPress || m.help {
		return
	}
	img, _, vul, det := m.layout()
	for i, r := range []rect{img, vul, det} {
		if !r.has(e.X, e.Y) {
			continue
		}
		m.focus = i
		switch e.Button {
		case tea.MouseButtonWheelUp:
			m.move(-3)
		case tea.MouseButtonWheelDown:
			m.move(3)
		case tea.MouseButtonLeft:
			if i == 0 {
				row := m.itop + e.Y - r.y - 1
				if row >= 0 && row < len(m.images()) {
					double := row == m.lastClickRow && time.Since(m.lastClick) < 400*time.Millisecond
					m.move(row - m.isel)
					m.lastClick, m.lastClickRow = time.Now(), row
					if double {
						m.activate()
					}
				}
			} else if i == 1 {
				if row := m.vtop + e.Y - r.y - 2; row >= 0 && row < len(m.rows()) {
					m.move(row - m.vsel)
				}
			}
		}
	}
}

func (m *model) key(k tea.KeyMsg) tea.Cmd {
	m.msg = ""
	if m.help {
		m.help = false
		return nil
	}
	if m.typing != nil {
		switch k.Type {
		case tea.KeyEnter:
			if m.typingImages {
				m.iquery, m.isel = *m.typing, 0
			} else {
				m.vquery, m.vsel = *m.typing, 0
			}
			m.typing = nil
		case tea.KeyEsc:
			m.typing = nil
		case tea.KeyBackspace:
			if r := []rune(*m.typing); len(r) > 0 {
				*m.typing = string(r[:len(r)-1])
			}
		case tea.KeyRunes, tea.KeySpace:
			*m.typing += string(k.Runes)
		}
		return nil
	}
	page := max(1, m.h/3)
	switch k.String() {
	case "q", "ctrl+c":
		return tea.Quit
	case "?":
		m.help = true
	case "down", "j":
		m.move(1)
	case "up", "k":
		m.move(-1)
	case "pgdown":
		m.move(page)
	case "pgup":
		m.move(-page)
	case "home", "g":
		m.move(-1 << 30)
	case "end", "G":
		m.move(1 << 30)
	case "tab", "right", "l":
		m.focus = (m.focus + 1) % 3
	case "shift+tab", "left", "h":
		m.focus = (m.focus + 2) % 3
	case "enter":
		m.activate()
	case "r":
		m.sc.Start(m.image())
	case "A":
		m.msg = fmt.Sprintf("%d immagini in coda (2 alla volta)", m.sc.StartAll())
	case "s":
		m.minSev, m.vsel = (m.minSev+len(scan.Sevs)-1)%len(scan.Sevs), 0
	case "f":
		m.fixable, m.vsel = !m.fixable, 0
	case "o":
		m.sortMode, m.vsel = (m.sortMode+1)%len(scan.SortModes), 0
	case "/":
		m.typingImages = m.focus == 0
		q := m.vquery
		if m.typingImages {
			q = m.iquery
		}
		m.typing = &q
	case "esc":
		if m.focus == 0 {
			m.iquery = ""
		} else {
			m.vquery = ""
		}
	case "x":
		m.showPlan, m.dscroll = !m.showPlan, 0
	case "e":
		m.export()
	case "u":
		if err := m.sc.Refresh(); err != nil {
			m.msg = "docker images: " + err.Error()
		}
	}
	return nil
}

// ---------- view ----------

func (m *model) View() string {
	if m.w == 0 {
		return ""
	}
	if m.w < 100 || m.h < 24 {
		return fmt.Sprintf("Terminale troppo piccolo (%dx%d): serve almeno 100x24", m.w, m.h)
	}
	if m.help {
		hb := box("Aiuto · tasti", helpText, 86, len(helpText)+2, true)
		return lipgloss.Place(m.w, m.h, lipgloss.Center, lipgloss.Center, strings.Join(hb, "\n"))
	}
	img, sum, vul, det := m.layout()
	left := m.viewImages(img)
	right := append(append(m.viewSummary(sum), m.viewVulns(vul)...), m.viewDetails(det)...)
	lines := []string{m.viewHeader()}
	for i := range left {
		lines = append(lines, left[i]+right[i])
	}
	return strings.Join(append(lines, m.viewFooter()), "\n")
}

func (m *model) spinner() string { return spin[m.tick%len(spin)] }

func (m *model) viewHeader() string {
	total, scanned, running, stale := m.sc.Counts()
	logo := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(green).Render(" ◆ cvescan ")
	parts := []string{fmt.Sprintf("%d immagini", total), fmt.Sprintf("%d scansionate", scanned)}
	if running > 0 {
		parts = append(parts, lipgloss.NewStyle().Foreground(sevColor["MEDIUM"]).Render(fmt.Sprintf("%s %d in corso", m.spinner(), running)))
	}
	if stale > 0 {
		parts = append(parts, lipgloss.NewStyle().Foreground(sevColor["MEDIUM"]).Render(fmt.Sprintf("↻ %d obsolete", stale)))
	}
	right := dim.Render("ordinamento: " + scan.SortModes[m.sortMode] + "  │  ? aiuto ")
	left := logo + "  " + strings.Join(parts, dim.Render(" · "))
	return left + strings.Repeat(" ", max(1, m.w-ansi.StringWidth(left)-ansi.StringWidth(right))) + right
}

func (m *model) viewFooter() string {
	st := lipgloss.NewStyle().Reverse(true)
	switch {
	case m.typing != nil:
		where := "vulnerabilità"
		if m.typingImages {
			where = "immagini"
		}
		return st.Render(fit(" cerca "+where+": "+*m.typing+"█   Invio conferma · Esc annulla", m.w))
	case m.msg != "":
		return st.Render(fit(" "+m.msg, m.w))
	}
	return dim.Render(fit(" Tab pannello · ↑↓ muovi · Invio scan · r riscan · A tutte · s severità · f fix · o ordina · / cerca · x correggi · e export · ? aiuto · q esci", m.w))
}

func (m *model) viewImages(r rect) []string {
	imgs := m.images()
	title := fmt.Sprintf("Immagini (%d)", len(imgs))
	if m.iquery != "" {
		title += " /" + m.iquery
	}
	body := r.h - 2
	var lines []string
	if len(imgs) == 0 {
		lines = []string{dim.Render("Nessuna immagine")}
	}
	m.image() // clamp di isel
	m.itop = min(max(m.itop, m.isel-body+1), m.isel)
	m.itop = max(0, m.itop)
	nw := r.w - 4 - 9
	for i := m.itop; i < min(len(imgs), m.itop+body); i++ {
		img, st := imgs[i], m.sc.State(imgs[i])
		badge, bs := "·", dim
		switch {
		case st.Scanning:
			badge, bs = m.spinner(), lipgloss.NewStyle().Foreground(sevColor["MEDIUM"])
		case st.Err != nil || (st.Result != nil && st.Result.Info.Packages == 0):
			badge, bs = "!", lipgloss.NewStyle().Foreground(sevColor["HIGH"])
		case st.Result != nil:
			s := st.Result.Stats()
			c, h := s.BySev["CRITICAL"], s.BySev["HIGH"]
			if c+h > 0 {
				badge, bs = fmt.Sprintf("%dC %dH", c, h), sevStyle("HIGH").Bold(true)
				if c > 0 {
					bs = sevStyle("CRITICAL")
				}
			} else {
				badge, bs = "✓", lipgloss.NewStyle().Foreground(green)
			}
			if st.Stale {
				badge = "↻ " + badge
			}
		}
		name := img
		if ansi.StringWidth(name) > nw {
			name = ansi.TruncateLeft(name, ansi.StringWidth(name)-nw+1, "…")
		}
		ns := lipgloss.NewStyle()
		if i == m.isel {
			ns = ns.Bold(true).Reverse(m.focus == 0)
		}
		lines = append(lines, ns.Render(fit(name, nw+1))+bs.Render(fmt.Sprintf("%8s", badge)))
	}
	return box(title, lines, r.w, r.h, m.focus == 0)
}

func (m *model) viewSummary(r rect) []string {
	img := m.image()
	st := m.sc.State(img)
	var l []string
	switch {
	case st.Scanning:
		l = []string{lipgloss.NewStyle().Foreground(sevColor["MEDIUM"]).Bold(true).Render(m.spinner() + " " + img + ": " + st.Status)}
	case st.Err != nil:
		l = []string{bold.Render(img), sevStyle("HIGH").Render("Errore: " + st.Err.Error())}
	case st.Result == nil:
		l = []string{bold.Render(img), dim.Render("Non ancora scansionata: premi Invio (o doppio clic)")}
	}
	if l != nil || st.Result == nil {
		return box("Riepilogo", l, r.w, r.h, false)
	}
	info := st.Result.Info
	head := bold.Render(info.Image)
	if st.Stale {
		head += lipgloss.NewStyle().Foreground(sevColor["MEDIUM"]).Render("   ↻ immagine ricostruita dopo la scansione: premi r")
	}
	l = []string{head, fmt.Sprintf("OS: %s   ecosystem: %s   pacchetti: %d   scansione: %s",
		info.OS, strings.Join(info.Ecosystems, ", "), info.Packages, info.Time)}
	if info.Packages == 0 {
		l = append(l, sevStyle("HIGH").Render("Nessun pacchetto riconosciuto (OS supportati: Debian, Ubuntu, Alpine, Wolfi; binari Go)"))
		return box("Riepilogo", l, r.w, r.h, false)
	}
	s := st.Result.Stats()
	l = append(l, fmt.Sprintf("CVE: %d   con fix: %d   senza fix: %d   occorrenze per pacchetto: %d %s",
		s.CVEs, s.Fixable, s.CVEs-s.Fixable, s.Occurrences, dim.Render("(il conteggio di Harbor/Trivy)")))
	mx := 1
	for _, n := range s.BySev {
		mx = max(mx, n)
	}
	barw := r.w - 4 - 17
	for _, sev := range scan.Sevs {
		n := s.BySev[sev]
		bar := strings.Repeat("█", (barw*n+mx-1)/mx)
		l = append(l, sevStyle(sev).Render(fmt.Sprintf("%-10s%5d  ", sev, n))+lipgloss.NewStyle().Foreground(sevColor[sev]).Render(bar))
	}
	return box("Riepilogo", l, r.w, r.h, false)
}

func (m *model) viewVulns(r rect) []string {
	rows := m.rows()
	flt := "≥" + scan.Sevs[m.minSev]
	if m.fixable {
		flt += " · solo fix"
	}
	if m.vquery != "" {
		flt += " · /" + m.vquery
	}
	title := fmt.Sprintf("Vulnerabilità (%d)   filtro: %s   ordine: %s", len(rows), flt, scan.SortModes[m.sortMode])
	hdr := ""
	for _, c := range cols {
		hdr += fit(c.name, c.w)
	}
	lines := []string{lipgloss.NewStyle().Bold(true).Underline(true).Render(fit(hdr+"SUMMARY", r.w-4))}
	body := r.h - 3
	if len(rows) == 0 {
		if st := m.sc.State(m.image()); st.Result != nil && st.Result.Info.Packages > 0 {
			lines = append(lines, "", lipgloss.NewStyle().Foreground(green).Bold(true).Render("  ✓ Nessuna vulnerabilità con questi filtri"))
		}
		return box(title, lines, r.w, r.h, m.focus == 1)
	}
	m.vsel = max(0, min(m.vsel, len(rows)-1))
	m.vtop = max(0, min(max(m.vtop, m.vsel-body+1), m.vsel))
	for i := m.vtop; i < min(len(rows), m.vtop+body); i++ {
		v := rows[i]
		sel, rev := i == m.vsel, i == m.vsel && m.focus == 1
		base := lipgloss.NewStyle().Bold(sel).Reverse(rev)
		score := ""
		if v.Score > 0 {
			score = fmt.Sprintf("%.1f", v.Score)
		}
		mid := fit(score, cols[1].w) + fit(v.ID, cols[2].w-1) + " " + fit(strings.ToLower(strings.Split(v.Eco, ":")[0]), cols[3].w) +
			fit(v.Pkg, cols[4].w-1) + " " + fit(v.Ver, cols[5].w-1) + " "
		fixed, fs := "-", base
		if v.Fixed != "" {
			fixed, fs = v.Fixed, base.Foreground(green)
		}
		lines = append(lines, sevStyle(v.Sev).Reverse(rev).Render(fit("● "+v.Sev, cols[0].w))+base.Render(mid)+
			fs.Render(fit(fixed, cols[6].w-1)+" ")+base.Render(fit(v.Summary, max(0, r.w-4-ansi.StringWidth(hdr)))))
	}
	return box(title, lines, r.w, r.h, m.focus == 1)
}

func (m *model) viewDetails(r rect) []string {
	tw := r.w - 4
	var lines []string
	st := m.sc.State(m.image())
	title := "Dettaglio   (x piano di correzione)"
	if m.showPlan && st.Result != nil {
		title = "Piano di correzione   (x torna al dettaglio · e salva su file)"
		for _, l := range scan.FixPlan(st.Result) {
			if strings.HasPrefix(l, "#") {
				lines = append(lines, dim.Render(l))
			} else {
				lines = append(lines, lipgloss.NewStyle().Foreground(green).Bold(true).Render(l))
			}
		}
	} else if rows := m.rows(); len(rows) > 0 {
		v := rows[min(m.vsel, len(rows)-1)]
		score := ""
		if v.Score > 0 {
			score = fmt.Sprintf(" %.1f", v.Score)
		}
		fix := sevStyle("HIGH").Render("nessun fix disponibile")
		if v.Fixed != "" {
			fix = lipgloss.NewStyle().Foreground(green).Render(v.Fixed)
		}
		lines = []string{
			sevStyle(v.Sev).Bold(true).Render(v.ID + "   " + v.Sev + score),
			"Pacchetto:  " + v.Pkg + " " + v.Ver + dim.Render("   ["+v.Eco+"]"),
			"Trovato in: " + strings.Join(v.Where, ", "),
			"Fix:        " + fix,
			"Alias:      " + strings.Join(v.Aliases, ", "), "",
		}
		text := v.Details
		if text == "" {
			text = v.Summary
		}
		lines = append(lines, strings.Split(ansi.Wordwrap(text, tw, ""), "\n")...)
		lines = append(lines, "", bold.Render("Riferimenti:"))
		for _, u := range v.Refs {
			lines = append(lines, dim.Render("  "+u))
		}
	}
	m.dscroll = max(0, min(m.dscroll, len(lines)-(r.h-2)))
	return box(title, lines[min(m.dscroll, len(lines)):], r.w, r.h, m.focus == 2)
}
