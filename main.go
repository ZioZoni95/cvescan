// cvescan: scanner CVE per immagini Docker locali via OSV.dev, con TUI e GUI.
//
//	cvescan                  TUI con l'elenco delle immagini locali
//	cvescan <immagine>       TUI, con l'immagine scansionata subito
//	cvescan <img> > out.json output JSON quando stdout non è un terminale (per la CI)
//	cvescan gui [--hidden]   GUI desktop (binario compilato con -tags gui); --hidden: solo nella barra
//	cvescan notify           scarica i bollettini e notifica quelli nuovi (usato dal timer)
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"cvescan/scan"
	"cvescan/tui"
)

// runGUI è impostata da main_gui.go solo nelle build con -tags gui (la webview richiede CGO).
var runGUI func(sc *scan.Scanner, hidden bool) error

func main() {
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Println("uso: cvescan [immagine] | cvescan gui\n  con stdout rediretto e un'immagine: report JSON")
		return
	}
	if len(args) > 0 && args[0] == "gui" {
		if runGUI == nil {
			fail("questo binario è senza GUI: compila con  make gui")
		}
		if err := runGUI(scan.NewScanner(), slices.Contains(args, "--hidden")); err != nil {
			fail(err.Error())
		}
		return
	}
	if len(args) > 0 && args[0] == "notify" {
		if err := scan.NewScanner().FetchBulletins(); err != nil {
			fail(err.Error())
		}
		return
	}
	image := ""
	if len(args) > 0 {
		image = args[0]
	}
	if fi, _ := os.Stdout.Stat(); image != "" && fi.Mode()&os.ModeCharDevice == 0 {
		r, err := scan.Scan(image, func(m string) { fmt.Fprintln(os.Stderr, "[*]", m) })
		if err != nil {
			fail(err.Error())
		}
		if r.Info.Packages == 0 {
			fail(fmt.Sprintf("nessun pacchetto riconosciuto in %s (%s)", image, r.Info.OS))
		}
		if r, err = scan.WithIgnores(r); err != nil {
			fail("elenco CVE accettate illeggibile: " + err.Error())
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", " ")
		enc.Encode(r)
		return
	}
	if err := tui.Run(scan.NewScanner(), image); err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "cvescan:", msg)
	os.Exit(1)
}
