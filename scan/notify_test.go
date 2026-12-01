package scan

import (
	"strings"
	"testing"
)

func TestNewBulletins(t *testing.T) {
	old := []Bulletin{{URL: "a", Title: "vecchio"}}
	now := []Bulletin{{URL: "a", Title: "vecchio aggiornato"}, {URL: "b", Title: "altro", CVEs: []string{"CVE-1"}},
		{URL: "c", Title: "<mio>", CVEs: []string{"CVE-2"}}}
	fresh, mine := newBulletins(old, now, map[string][]string{"CVE-2": {Host}})
	if len(fresh) != 2 || mine != 1 || fresh[0].URL != "c" {
		t.Fatal(fresh, mine)
	}
	title, body := notification(fresh, mine)
	if title != "2 nuovi bollettini (1 ti riguarda)" || !strings.HasPrefix(body, "• &lt;mio&gt;") {
		t.Fatal(title, body)
	}
	if fresh, _ := newBulletins(now, now, nil); len(fresh) != 0 {
		t.Fatal("niente di nuovo")
	}
	if s, _ := units("/home/a b/100%/cvescan"); !strings.Contains(s, `ExecStart="/home/a b/100%%/cvescan" notify`) {
		t.Fatal(s)
	}
}
