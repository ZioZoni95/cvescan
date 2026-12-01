package scan

// Notifiche desktop per i bollettini nuovi, e il timer systemd che li controlla ad app chiusa.

import (
	"cmp"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

var notifySend = func(title, body string) error { // var: i test non mostrano notifiche vere
	return exec.Command("notify-send", "-a", "cvescan", "-i", "security-high", "--", title, body).Run()
}

func bulletinKey(b Bulletin) string { return cmp.Or(b.URL, b.Title) }

// newBulletins: quelli non presenti nello scaricamento precedente; prima quelli che riguardano il PC o le immagini.
func newBulletins(old, now []Bulletin, local map[string][]string) (fresh []Bulletin, mine int) {
	seen := map[string]bool{}
	for _, b := range old {
		seen[bulletinKey(b)] = true
	}
	var other []Bulletin
	for _, b := range now {
		if seen[bulletinKey(b)] {
			continue
		}
		if slices.ContainsFunc(b.CVEs, func(id string) bool { return len(local[id]) > 0 }) {
			fresh = append(fresh, b)
		} else {
			other = append(other, b)
		}
	}
	mine = len(fresh)
	return append(fresh, other...), mine
}

func notification(fresh []Bulletin, mine int) (title, body string) {
	title = fmt.Sprintf("%d nuovi bollettini", len(fresh))
	if len(fresh) == 1 {
		title = "1 nuovo bollettino"
	}
	if mine > 0 {
		title += fmt.Sprintf(" (%d ti riguardano)", mine)
		if mine == 1 {
			title = strings.Replace(title, "riguardano", "riguarda", 1)
		}
	}
	var lines []string
	for _, b := range fresh[:min(3, len(fresh))] {
		lines = append(lines, "• "+html.EscapeString(b.Title))
	}
	if len(fresh) > 3 {
		lines = append(lines, fmt.Sprintf("e altri %d: apri cvescan → Bollettini", len(fresh)-3))
	}
	return title, strings.Join(lines, "\n")
}

const timerName = "cvescan-notify"

func unitDir() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "systemd", "user"), err
}

// BackgroundNotify dice se il controllo ad app chiusa è attivo.
func BackgroundNotify() bool {
	return exec.Command("systemctl", "--user", "is-enabled", "--quiet", timerName+".timer").Run() == nil
}

func units(exe string) (service, timer string) {
	exe = strings.ReplaceAll(exe, "%", "%%")
	return "[Unit]\nDescription=cvescan: nuovi bollettini CVE\n\n[Service]\nType=oneshot\nExecStart=\"" + exe + "\" notify\nTimeoutStartSec=10min\n",
		"[Unit]\nDescription=cvescan: controllo bollettini ogni 30 minuti\n\n[Timer]\nOnStartupSec=2min\nOnUnitActiveSec=30min\n\n[Install]\nWantedBy=timers.target\n"
}

// SetBackgroundNotify installa o rimuove un timer systemd dell'utente che esegue "<questo binario> notify".
func SetBackgroundNotify(on bool) error {
	dir, err := unitDir()
	if err != nil {
		return err
	}
	service, timer := filepath.Join(dir, timerName+".service"), filepath.Join(dir, timerName+".timer")
	systemctl := func(args ...string) error {
		out, err := exec.Command("systemctl", append([]string{"--user"}, args...)...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
		}
		return nil
	}
	if !on {
		if err := systemctl("disable", "--now", timerName+".timer"); err != nil {
			return err
		}
		os.Remove(service)
		os.Remove(timer)
		return systemctl("daemon-reload")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	s, t := units(exe)
	if err := os.WriteFile(service, []byte(s), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(timer, []byte(t), 0o644); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	return systemctl("enable", "--now", timerName+".timer")
}
