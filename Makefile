# TUI: binario statico, nessuna dipendenza di sistema.
# GUI: Fyne richiede CGO e le librerie grafiche di sviluppo; su Debian/Ubuntu:
#   sudo apt install gcc libgl1-mesa-dev xorg-dev libxxf86vm-dev
PREFIX ?= $(HOME)/.local
.PHONY: build gui test install
build:
	CGO_ENABLED=0 go build -o cvescan .
gui:
	go build -tags gui -o cvescan-gui .
test:
	go vet ./... && go vet -tags gui ./... && go test ./...
# installa binari, icona e voce nel menu applicazioni (solo per l'utente corrente)
install: build gui
	install -Dm755 cvescan $(PREFIX)/bin/cvescan
	install -Dm755 cvescan-gui $(PREFIX)/bin/cvescan-gui
	install -Dm644 gui/icon.svg $(PREFIX)/share/icons/hicolor/scalable/apps/cvescan.svg
	printf '[Desktop Entry]\nType=Application\nName=cvescan\nComment=Scanner CVE per immagini Docker locali\nExec=$(PREFIX)/bin/cvescan-gui gui\nIcon=cvescan\nTerminal=false\nCategories=Development;Security;\n' \
		| install -Dm644 /dev/stdin $(PREFIX)/share/applications/cvescan.desktop
