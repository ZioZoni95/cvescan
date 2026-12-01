//go:build gui

package gui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var themes = []string{"system", "dark", "light", "midnight", "nord"}

func themeFile() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "cvescan", "theme"), err
}

// Theme è il tema salvato; in un file perché non è garantito che la webview conservi localStorage.
func (a *App) Theme() string {
	if f, err := themeFile(); err == nil {
		if b, err := os.ReadFile(f); err == nil && slices.Contains(themes, strings.TrimSpace(string(b))) {
			return strings.TrimSpace(string(b))
		}
	}
	return "system"
}

func (a *App) SetTheme(name string) error {
	f, err := themeFile()
	if err != nil || !slices.Contains(themes, name) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		return err
	}
	return os.WriteFile(f, []byte(name+"\n"), 0o644)
}
