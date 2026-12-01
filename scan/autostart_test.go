package scan

import (
	"strings"
	"testing"
)

func TestAutostart(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if Autostart() || SetAutostart(false) != nil {
		t.Fatal("senza voce non è attivo, e disattivarlo non è un errore")
	}
	if err := SetAutostart(true); err != nil || !Autostart() {
		t.Fatal(err)
	}
	if err := SetAutostart(false); err != nil || Autostart() {
		t.Fatal(err)
	}
	if s, err := autostartEntry("/home/a b/100%/cvescan-gui"); err != nil || !strings.Contains(s, `Exec="/home/a b/100%%/cvescan-gui" gui --hidden`) {
		t.Fatal(s, err)
	}
	if _, err := autostartEntry("/home/$x/cvescan-gui"); err == nil {
		t.Fatal("percorso da rifiutare")
	}
}
