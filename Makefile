# TUI: binario statico, nessuna dipendenza di sistema.
# GUI: Fyne richiede CGO e le librerie grafiche di sviluppo; su Debian/Ubuntu:
#   sudo apt install gcc libgl1-mesa-dev xorg-dev libxxf86vm-dev
PREFIX ?= $(HOME)/.local
.PHONY: build gui test install
build:
	CGO_ENABLED=0 go build -o cvescan .
# shortcut: se manca libxxf86vm-dev ma c'è la libreria di runtime, il linker usa un symlink locale in .build/;
# con  sudo apt install libxxf86vm-dev  il ripiego non serve più.
gui:
	@if ! ld -lXxf86vm -o /dev/null 2>/dev/null && ls /usr/lib/*/libXxf86vm.so.1 >/dev/null 2>&1; then \
		mkdir -p .build && ln -sf $$(ls /usr/lib/*/libXxf86vm.so.1 | head -1) .build/libXxf86vm.so; fi
	CGO_LDFLAGS="-L$(CURDIR)/.build $(CGO_LDFLAGS)" go build -tags gui -o cvescan-gui .
test:
	go vet ./... && go vet -tags gui ./... && go test ./...
# installa binari, icona e voce nel menu applicazioni (solo per l'utente corrente)
install: build gui
	install -Dm755 cvescan $(PREFIX)/bin/cvescan
	install -Dm755 cvescan-gui $(PREFIX)/bin/cvescan-gui
	install -Dm644 gui/icon.svg $(PREFIX)/share/icons/hicolor/scalable/apps/cvescan.svg
	printf '[Desktop Entry]\nType=Application\nName=cvescan\nComment=Scanner CVE per immagini Docker locali\nExec=$(PREFIX)/bin/cvescan-gui gui\nIcon=cvescan\nTerminal=false\nCategories=Development;Security;\n' \
		| install -Dm644 /dev/stdin $(PREFIX)/share/applications/cvescan.desktop
