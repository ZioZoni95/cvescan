//go:build gui

package gui

import (
	"image/png"
	"os"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/test"

	"cvescan/scan"
)

// Smoke test della GUI fuori schermo: costruisce la finestra sull'immagine indicata (già in cache)
// e verifica che la tabella si popoli. Con CVESCAN_SNAPSHOT=file.png salva anche uno screenshot.
func TestGUISmoke(t *testing.T) {
	img := os.Getenv("CVESCAN_IMAGE")
	if img == "" {
		t.Skip("imposta CVESCAN_IMAGE con un'immagine già scansionata")
	}
	a := test.NewApp()
	a.Settings().SetTheme(macTheme{})
	u := &ui{sc: scan.NewScanner(), a: a, w: a.NewWindow("cvescan"), sevOn: map[string]bool{}, sortMode: scan.SortModes[0], vsel: -1}
	u.w.SetContent(u.build())
	u.w.Resize(fyne.NewSize(1500, 950))
	u.filterImages()
	u.sel = img
	u.poll()
	if st := u.sc.State(img); st.Result == nil {
		t.Skip("immagine non in cache")
	}
	if len(u.rows) == 0 {
		t.Fatal("tabella vuota")
	}
	u.vsel = 0
	u.showDetail()
	if p := os.Getenv("CVESCAN_SNAPSHOT"); p != "" {
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		png.Encode(f, u.w.Canvas().Capture())
		u.showTab(1) // secondo screenshot: piano di correzione
		f2, _ := os.Create(p + ".plan.png")
		defer f2.Close()
		png.Encode(f2, u.w.Canvas().Capture())
	}
}

// L'icona deve essere un SVG valido e rasterizzabile; con CVESCAN_SNAPSHOT ne salva l'anteprima.
func TestIcon(t *testing.T) {
	a := test.NewApp()
	w := a.NewWindow("icona")
	img := canvas.NewImageFromResource(Icon)
	img.FillMode = canvas.ImageFillContain
	w.SetContent(img)
	w.Resize(fyne.NewSize(256, 256))
	out := w.Canvas().Capture()
	if r, g, b, _ := out.At(out.Bounds().Dx()/2, out.Bounds().Dy()/2).RGBA(); r+g+b == 0 {
		t.Fatal("icona non renderizzata")
	}
	if p := os.Getenv("CVESCAN_SNAPSHOT"); p != "" {
		f, _ := os.Create(p + ".icon.png")
		defer f.Close()
		png.Encode(f, out)
		w.Resize(fyne.NewSize(32, 32)) // anche a dimensione da barra/taskbar
		f2, _ := os.Create(p + ".icon32.png")
		defer f2.Close()
		png.Encode(f2, w.Canvas().Capture())
	}
}
