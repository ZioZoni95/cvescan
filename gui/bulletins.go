//go:build gui

package gui

import (
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"cvescan/scan"
)

type Bulletins struct {
	scan.Feed
	BotDir string              `json:"botDir"`
	Stale  bool                `json:"stale"` // più vecchio di un giro del bot
	Local  map[string][]string `json:"local"` // CVE -> immagini locali
}

// Bulletins legge i dati salvati; con refresh interroga prima le fonti.
func (a *App) Bulletins(refresh bool) (Bulletins, error) {
	if refresh {
		a.botJob.Lock()
		defer a.botJob.Unlock()
		if err := a.sc.FetchBulletins(); err != nil {
			return Bulletins{}, err
		}
	}
	f, age, err := a.sc.CachedFeed()
	return Bulletins{Feed: f, BotDir: scan.BotDir(), Stale: age > 30*time.Minute, Local: a.sc.LocalCVEs()}, err
}

func (a *App) PickBotDir() (bool, error) {
	dir, err := runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{Title: "Cartella del cve_bot"})
	if err != nil || dir == "" {
		return false, err
	}
	return true, scan.SetBotDir(dir)
}
