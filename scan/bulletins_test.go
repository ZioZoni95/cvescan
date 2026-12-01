package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

// Finto cve_bot: esegue davvero lo script, con una fonte che fallisce a comando.
func TestFetchBulletinsPartial(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "cve_bot")
	os.MkdirAll(dir, 0o755)
	for name, src := range map[string]string{
		"__init__.py":   "",
		"config.py":     "class Config:\n    min_cvss = 0\n    sections = ()\n    @classmethod\n    def from_env(cls): return cls()\n",
		"filters.py":    "def passes(i, c): return True\n",
		"categories.py": "def classify(i): return ('Altro', '')\n",
		"bot.py": `import os, types
def ok():
    return [types.SimpleNamespace(guid="g", source="ACN", severity="ALTA", cvss=None, title="t", summary="", url="",
        published=None, impact="", poc=False, cves=["CVE-2026-1"], cve_id="CVE-2026-1", products=[])]
def down():
    if os.path.exists(os.path.join(os.path.dirname(__file__), "down")): raise RuntimeError("NVD giu")
    return []
def default_fetchers(cfg): return [ok, down]
def collect(fs):
    out = []
    for f in fs:
        try: out += f()
        except Exception: pass
    return out
`,
	} {
		os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644)
	}
	if err := SetBotDir(dir); err != nil {
		t.Fatal(err)
	}
	s := &Scanner{cache: t.TempDir()}
	var notified []string
	old := notifySend
	defer func() { notifySend = old }()
	notifySend = func(title, _ string) error { notified = append(notified, title); return nil }
	down := filepath.Join(dir, "down")
	os.WriteFile(down, nil, 0o644)
	if err := s.FetchBulletins(); err == nil || !strings.Contains(err.Error(), "parziale") {
		t.Fatal("primo scaricamento parziale:", err)
	}
	if f, _, _ := s.CachedFeed(); len(f.Items) != 1 || f.Items[0].Sev != "HIGH" {
		t.Fatalf("%+v", f)
	}
	os.WriteFile(s.feedPath(), []byte("[]"), 0o644)
	if err := s.FetchBulletins(); err == nil || !strings.Contains(err.Error(), "precedenti") {
		t.Fatal(err)
	}
	if f, _, _ := s.CachedFeed(); len(f.Items) != 0 {
		t.Fatal("i dati precedenti sono stati sovrascritti")
	}
	os.Remove(down)
	for range 2 { // il secondo giro non ha novità
		if err := s.FetchBulletins(); err != nil {
			t.Fatal(err)
		}
	}
	if len(notified) != 1 || notified[0] != "1 nuovo bollettino" {
		t.Fatal(notified)
	}
}
