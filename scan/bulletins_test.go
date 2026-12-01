package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLocalCVEs(t *testing.T) {
	s := &Scanner{images: []string{"a:1"}, results: map[string]*Result{"a:1": {Vulns: []Vuln{
		{ID: "DEBIAN-CVE-2026-1"}, {ID: "GO-2026-5", Aliases: []string{"CVE-2026-2", "CVE-2026-1"}},
		{ID: "CVE-2026-3", Ignored: &Ignore{}},
	}}}}
	if got := s.LocalCVEs(); !reflect.DeepEqual(got, map[string][]string{"CVE-2026-1": {"a:1"}, "CVE-2026-2": {"a:1"}}) {
		t.Fatal(got)
	}
}

func TestBotDir(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "cve_bot")
	if SetBotDir(dir) == nil || BotDir() != "" {
		t.Fatal("cartella senza bot.py accettata")
	}
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "bot.py"), nil, 0o644)
	if err := SetBotDir(dir); err != nil || BotDir() != dir {
		t.Fatal(err)
	}
}
