//go:build gui

package gui

// Icona nella barra di sistema: chiudendo la finestra cvescan resta lì e continua a controllare i bollettini.

import (
	"context"
	"time"

	"fyne.io/systray"
	"github.com/godbus/dbus/v5"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"cvescan/scan"
)

// trayAvailable: senza un host per le icone, nascondere la finestra la renderebbe irraggiungibile.
func trayAvailable() bool {
	bus, err := dbus.SessionBus()
	if err != nil {
		return false
	}
	var has bool
	err = bus.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, "org.kde.StatusNotifierWatcher").Store(&has)
	return err == nil && has
}

// waitTray: al login l'host delle icone può non essere ancora pronto; se non arriva, la finestra va mostrata.
func waitTray(max time.Duration) bool {
	for end := time.Now().Add(max); !trayAvailable(); time.Sleep(500 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

func (a *App) show() {
	runtime.WindowShow(a.ctx)
	runtime.WindowUnminimise(a.ctx)
}

// checkBulletins scarica i bollettini (i nuovi vengono notificati) e dice al frontend di rileggerli.
func (a *App) checkBulletins() {
	if scan.BotDir() == "" {
		return
	}
	a.botJob.Lock()
	defer a.botJob.Unlock()
	if err := a.sc.FetchBulletins(); err != nil {
		runtime.LogWarning(a.ctx, err.Error())
		return
	}
	runtime.EventsEmit(a.ctx, "news")
}

// startTray mostra l'icona e avvia il controllo periodico; restituisce la funzione di chiusura.
func (a *App) startTray(ctx context.Context) func() {
	start, end := systray.RunWithExternalLoop(func() {
		systray.SetIcon(iconPNG)
		systray.SetTitle("cvescan")
		systray.SetTooltip("cvescan")
		open := systray.AddMenuItem("Apri cvescan", "")
		check := systray.AddMenuItem("Controlla bollettini ora", "")
		auto := systray.AddMenuItemCheckbox("Avvia al login", "", scan.Autostart())
		systray.AddSeparator()
		quit := systray.AddMenuItem("Esci", "")
		systray.SetOnTapped(a.show)
		go func() {
			for {
				select {
				case <-open.ClickedCh:
					a.show()
				case <-check.ClickedCh:
					go a.checkBulletins()
				case <-auto.ClickedCh:
					if err := scan.SetAutostart(!auto.Checked()); err != nil {
						runtime.LogWarning(a.ctx, err.Error())
					}
					if scan.Autostart() {
						auto.Check()
					} else {
						auto.Uncheck()
					}
				case <-quit.ClickedCh:
					a.quitting.Store(true)
					runtime.Quit(a.ctx)
				}
			}
		}()
	}, nil)
	start()
	// il timer è in Go: quello di una finestra nascosta può essere rallentato dalla webview
	go func() {
		tick := time.NewTicker(30 * time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				a.checkBulletins()
			}
		}
	}()
	return end
}

// beforeClose: true = la finestra non si chiude.
func (a *App) beforeClose(ctx context.Context) bool {
	if a.installing.Load() { // chiudere a metà lascerebbe dpkg interrotto
		a.quitting.Store(false)
		a.show()
		runtime.MessageDialog(ctx, runtime.MessageDialogOptions{Type: runtime.WarningDialog, Title: "cvescan",
			Message: "Aggiornamento del PC in corso: attendi che finisca prima di chiudere."})
		return true
	}
	// un segnale (kill, fine sessione) deve chiudere, non nascondere
	if a.quitting.Load() || len(a.signals) > 0 || !trayAvailable() {
		return false
	}
	runtime.WindowHide(ctx)
	return true
}
