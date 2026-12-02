package scan

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestQueryOSVPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Version   string `json:"version"`
				PageToken string `json:"page_token"`
			} `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		res := []map[string]any{}
		for _, q := range req.Queries {
			one := map[string]any{"vulns": []map[string]string{{"id": q.Version + q.PageToken}}}
			if q.Version == "big" && len(q.PageToken) < 2 {
				one["next_page_token"] = q.PageToken + "+"
			}
			res = append(res, one)
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	}))
	defer srv.Close()
	old := osvURL
	osvURL = srv.URL
	defer func() { osvURL = old }()
	got, err := queryOSV([]Pkg{{Name: "a", Version: "small"}, {Name: "b", Version: "big"}})
	if err != nil || !slices.Equal(got[0], []string{"small"}) || !slices.Equal(got[1], []string{"big", "big+", "big++"}) {
		t.Fatal(got, err)
	}
}

func TestTruncated(t *testing.T) {
	r := &Result{}
	for i := range 1000 {
		r.Vulns = append(r.Vulns, Vuln{ID: fmt.Sprint(i), Pkg: "linux"})
	}
	if !truncated(r) {
		t.Fatal("scansione tagliata non riconosciuta")
	}
	r.Info.Paged = true
	if truncated(r) {
		t.Fatal("scansione completa segnata come tagliata")
	}
}

func TestFetchAllKeepsOnlyWantedPackages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"id":"X","affected":[{"package":{"name":"linux","ecosystem":"Ubuntu:26.04:LTS"},"ranges":[{"events":[{"fixed":"2"}]}]},
			{"package":{"name":"linux-aws","ecosystem":"Ubuntu:26.04:LTS"}}]}`))
	}))
	defer srv.Close()
	old := osvURL
	osvURL = srv.URL
	defer func() { osvURL = old }()
	got, err := fetchAll([]string{"X"}, true, map[[2]string]bool{{"linux", "Ubuntu:26.04:LTS"}: true})
	if err != nil || len(got["X"].Affected) != 1 || fixedVersion(got["X"], "linux", "Ubuntu:26.04:LTS", "1") != "2" {
		t.Fatal(got["X"], err)
	}
	if got, _ := fetchAll([]string{"X"}, true, nil); len(got["X"].Affected) != 0 {
		t.Fatal("senza pacchetti richiesti non si tiene nulla")
	}
}
