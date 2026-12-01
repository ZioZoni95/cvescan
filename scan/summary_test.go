package scan

import "testing"

func TestSummarize(t *testing.T) {
	r := func(img string, v ...Vuln) *Result { return &Result{Info: Info{Image: img}, Vulns: v} }
	s := Summarize([]*Result{
		r("a:1", Vuln{ID: "A", Sev: "LOW", Pkg: "ssl", Fixed: "2"}, Vuln{ID: "B", Sev: "HIGH", Pkg: "z"}),
		r("b:1", Vuln{ID: "A", Sev: "CRITICAL", Pkg: "ssl", Fixed: "2"}, Vuln{ID: "C", Sev: "HIGH", Pkg: "q", Fixed: "1", Ignored: &Ignore{}}),
		r("a:1-patched", Vuln{ID: "D", Sev: "HIGH"}), nil,
	}, 5)
	if s.Images != 2 || s.CVEs != 2 || s.Fixable != 1 || s.BySev["CRITICAL"] != 1 || s.BySev["HIGH"] != 1 || s.BySev["LOW"] != 0 {
		t.Fatalf("%+v", s)
	}
	if len(s.Top) != 1 || s.Top[0] != (Upgrade{Pkg: "ssl", CVEs: 1, Images: 2, Sev: "CRITICAL"}) {
		t.Fatalf("%+v", s.Top)
	}
}
