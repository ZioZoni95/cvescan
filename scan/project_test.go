package scan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestProjects(t *testing.T) {
	root := t.TempDir()
	write := func(p, s string) string {
		p = filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(s), 0o644)
		return filepath.Dir(p)
	}
	byDir := write("work/log_export-ms/Dockerfile", "FROM x\n")
	byMod := write("work/altro/go.mod", "module git.it/team/log-export-ms/v2\n")
	write("work/log-export-ms-old/Dockerfile", "")
	write("go/pkg/mod/log-export-ms/go.mod", "module log-export-ms\n")
	write(".cache/log-export-ms/Dockerfile", "")
	got := findProjects(root, "reg:5000/team/log-export-ms:dev")
	slices.Sort(got)
	want := []string{byMod, byDir}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", root)
	if err := RememberProject("traefik:v3", byDir); err != nil {
		t.Fatal(err)
	}
	if got := ProjectDirs("traefik:v4"); len(got) != 1 || got[0] != byDir {
		t.Fatal(got)
	}
}
