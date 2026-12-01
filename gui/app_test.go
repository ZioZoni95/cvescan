//go:build gui

package gui

import (
	"encoding/json"
	"os"
	"testing"

	"cvescan/scan"
)

// Contratto col frontend: nome spezzato in repo/short e liste mai null in JSON.
// Con CVESCAN_DUMP=file.json (e CVESCAN_IMAGE) salva i dati reali, per l'anteprima del frontend fuori da Wails.
func TestApp(t *testing.T) {
	a := &App{sc: scan.NewScanner()}
	r := a.row("host:5000/team/app:1.0")
	if r.Short != "app:1.0" || r.Repo != "host:5000/team" || r.State != "new" {
		t.Fatalf("%+v", r)
	}
	if r := a.row("alpine:3"); r.Repo != "" {
		t.Fatal(r.Repo)
	}
	b, err := json.Marshal(a.Image("inesistente:x"))
	var m map[string]any
	if err != nil || json.Unmarshal(b, &m) != nil || m["vulns"] == nil || m["plan"] == nil || m["sev"] == nil {
		t.Fatal(string(b), err)
	}
	if p := os.Getenv("CVESCAN_DUMP"); p != "" {
		b, _ := json.Marshal(map[string]any{"ov": a.Overview(), "img": a.Image(os.Getenv("CVESCAN_IMAGE"))})
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheme(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	a := &App{}
	if a.Theme() != "system" || a.SetTheme("nord") != nil || a.Theme() != "nord" {
		t.Fatal(a.Theme())
	}
	a.SetTheme("../x")
	if a.Theme() != "nord" {
		t.Fatal("tema sconosciuto salvato")
	}
}
