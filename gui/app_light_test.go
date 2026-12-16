//go:build gui

package gui

import (
	"strings"
	"testing"

	"cvescan/scan"
)

func TestLight(t *testing.T) {
	in := []scan.Vuln{{ID: "A", Details: "lungo", Refs: []string{"x"}, Summary: strings.Repeat("è", 300)}}
	out := light(in)
	if out[0].Details != "" || out[0].Refs != nil || len([]rune(out[0].Summary)) != 201 {
		t.Fatal(out[0])
	}
	if in[0].Details != "lungo" || len(in[0].Refs) != 1 {
		t.Fatal("la scansione in cache non va toccata")
	}
}
