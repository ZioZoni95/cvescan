package scan

// Avvio al login: una voce XDG in ~/.config/autostart che apre la GUI già nella barra di sistema.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func autostartFile() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "autostart", "cvescan.desktop"), err
}

func Autostart() bool {
	f, err := autostartFile()
	if err != nil {
		return false
	}
	_, err = os.Stat(f)
	return err == nil
}

func autostartEntry(exe string) (string, error) {
	// shortcut: nei percorsi con questi caratteri servirebbe l'escape della specifica desktop entry; si rifiuta
	if strings.ContainsAny(exe, "\"`$\\\n") {
		return "", errors.New("percorso del programma non adatto all'avvio automatico: " + exe)
	}
	return "[Desktop Entry]\nType=Application\nName=cvescan\nExec=\"" + strings.ReplaceAll(exe, "%", "%%") + "\" gui --hidden\nTerminal=false\n", nil
}

// SetAutostart crea o rimuove la voce che esegue "<questo binario> gui --hidden" al login.
func SetAutostart(on bool) error {
	f, err := autostartFile()
	if err != nil {
		return err
	}
	if !on {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	entry, err := autostartEntry(exe)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		return err
	}
	return os.WriteFile(f, []byte(entry), 0o644)
}
