# TUI: binario statico, nessuna dipendenza di sistema.
# GUI: Fyne richiede CGO e le librerie grafiche di sviluppo; su Debian/Ubuntu:
#   sudo apt install gcc libgl1-mesa-dev xorg-dev libxxf86vm-dev
.PHONY: build gui test
build:
	CGO_ENABLED=0 go build -o cvescan .
gui:
	go build -tags gui -o cvescan-gui .
test:
	go vet ./... && go vet -tags gui ./... && go test ./...
