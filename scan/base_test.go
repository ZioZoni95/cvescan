package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBase(t *testing.T) {
	for ref, want := range map[string]bool{
		"golang:1.25": true, "reg.it:5000/image/golang:1.25.7-alpine3.22": true, "golang:1.26": false,
		"golang:1.250": false, "mygolang:1.25": false, "golang:${V}": false, "golang": false,
	} {
		if usesImage(ref, "golang:1.25") != want {
			t.Error(ref, !want)
		}
	}
	if usesImage("evil/traefik:v3", "ghcr.io/x/traefik:v3") || !usesImage("alpine", "alpine:latest") {
		t.Error("repository")
	}
	root := t.TempDir()
	f := filepath.Join(root, "svc", "Dockerfile")
	os.MkdirAll(filepath.Dir(f), 0o755)
	src := "FROM reg.it/image/golang:1.25.7-alpine3.22 as build\nRUN x\nFROM alpine:3.22\n"
	os.WriteFile(f, []byte(src), 0o644)
	uses := findUses(root, "golang:1.25")
	if len(uses) != 1 {
		t.Fatal(uses)
	}
	key := fmt.Sprintf("%s:%d", f, 0)
	if _, err := PreviewBase(uses, map[string]string{key: "1.26 && rm"}); err == nil {
		t.Fatal("tag pericoloso accettato")
	}
	if _, err := PreviewBase(uses, map[string]string{"/etc/passwd:0": "1"}); err == nil {
		t.Fatal("file non trovato dalla ricerca accettato")
	}
	p, err := PreviewBase(uses, map[string]string{key: "1.26.11-alpine3.22"})
	if err != nil || !strings.Contains(p.Changes[0].Diff, "+FROM reg.it/image/golang:1.26.11-alpine3.22 as build") {
		t.Fatal(p, err)
	}
	if b, _ := os.ReadFile(f); string(b) != src {
		t.Fatal("anteprima ha scritto")
	}
	if err := p.Apply(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(f); string(b) != strings.Replace(src, "1.25.7", "1.26.11", 1) {
		t.Fatal(string(b))
	}
}
