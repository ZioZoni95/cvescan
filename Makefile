# TUI: binario statico, nessuna dipendenza di sistema.
# GUI: webview nativa (Wails), richiede CGO; su Debian/Ubuntu:
#   sudo apt install gcc libgtk-3-dev libwebkit2gtk-4.1-dev
PREFIX ?= $(HOME)/.local
.PHONY: build gui test install uninstall
GUITAGS = gui,desktop,production,webkit2_41
build:
	CGO_ENABLED=0 go build -o cvescan .
gui:
	go build -tags $(GUITAGS) -ldflags="-s -w" -o cvescan-gui .
test:
	go vet ./... && go vet -tags $(GUITAGS) ./... && go test -tags $(GUITAGS) ./...
# installa binari, icona e voce nel menu applicazioni (solo per l'utente corrente)
# Icon= è un percorso assoluto: col solo nome una icon-theme.cache vecchia nasconde l'icona
install: build gui
	install -Dm755 cvescan $(PREFIX)/bin/cvescan
	install -Dm755 cvescan-gui $(PREFIX)/bin/cvescan-gui
	install -Dm644 gui/icon.svg $(PREFIX)/share/icons/hicolor/scalable/apps/cvescan.svg
	printf '[Desktop Entry]\nType=Application\nName=cvescan\nComment=Scanner CVE per immagini Docker locali\nExec=$(PREFIX)/bin/cvescan-gui gui\nIcon=$(PREFIX)/share/icons/hicolor/scalable/apps/cvescan.svg\nTerminal=false\nCategories=Development;Security;\nStartupWMClass=cvescan\n' \
		| install -Dm644 /dev/stdin $(PREFIX)/share/applications/cvescan.desktop
uninstall:
	-systemctl --user disable --now cvescan-notify.timer
	rm -f $(HOME)/.config/systemd/user/cvescan-notify.service $(HOME)/.config/systemd/user/cvescan-notify.timer $(HOME)/.config/autostart/cvescan.desktop
	rm -f $(PREFIX)/bin/cvescan $(PREFIX)/bin/cvescan-gui $(PREFIX)/share/applications/cvescan.desktop \
		$(PREFIX)/share/icons/hicolor/scalable/apps/cvescan.svg
