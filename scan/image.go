// Package scan estrae i pacchetti da un'immagine Docker locale e li confronta con OSV.dev.
package scan

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path"
	"strings"
)

// GoBin è il buildinfo di un binario Go trovato nell'immagine.
type GoBin struct {
	GoVersion string
	Mods      map[string]string // modulo -> versione (già con i replace applicati)
}

var wanted = map[string]bool{
	"etc/os-release": true, "usr/lib/os-release": true, "var/lib/dpkg/status": true,
	"lib/apk/db/installed": true, "usr/lib/apk/db/installed": true,
}

// PkgManagers: binari che indicano un package manager disponibile nell'immagine (per il piano di correzione).
var PkgManagers = map[string]string{"usr/bin/apt-get": "apt", "sbin/apk": "apk", "usr/bin/apk": "apk"}

// layer: cosa un singolo layer aggiunge o toglie. entries: string (testo), *GoBin, true (presenza), nil (cancella).
type layer struct {
	whiteouts, opaques []string
	entries            map[string]any
}

// imageFiles ricostruisce, layer per layer, solo ciò che serve: os-release, db pacchetti, package manager, binari Go.
func imageFiles(image string) (map[string]any, error) {
	cmd := exec.Command("docker", "save", image)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	// Lettura in streaming: l'ordine dei membri nel tar non è garantito, quindi ogni layer viene
	// analizzato a sé e alla fine i layer vengono applicati nell'ordine del manifest.
	layers := map[string]*layer{}
	var manifest []struct{ Layers []string }
	tr := tar.NewReader(out)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			return nil, fmt.Errorf("lettura di docker save: %v %s", err, stderr.String())
		}
		if h.Name == "manifest.json" {
			if err := json.NewDecoder(tr).Decode(&manifest); err != nil {
				cmd.Process.Kill()
				cmd.Wait()
				return nil, fmt.Errorf("manifest.json: %w", err)
			}
		} else if h.Typeflag == tar.TypeReg && (strings.HasSuffix(h.Name, "layer.tar") || strings.HasPrefix(h.Name, "blobs/")) {
			if l := readLayer(tr); l != nil { // i blob non-tar (config, manifest OCI) danno nil
				layers[h.Name] = l
			}
		}
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("docker save %s: %s", image, strings.TrimSpace(stderr.String()))
	}
	if len(manifest) == 0 {
		return nil, fmt.Errorf("manifest.json mancante nell'output di docker save")
	}
	files := map[string]any{}
	for _, name := range manifest[0].Layers {
		l := layers[name]
		if l == nil {
			continue
		}
		for _, d := range l.opaques {
			deletePrefix(files, d+"/")
		}
		for _, t := range l.whiteouts {
			delete(files, t)
			deletePrefix(files, t+"/")
		}
		for p, v := range l.entries {
			if v == nil {
				delete(files, p)
			} else {
				files[p] = v
			}
		}
	}
	return files, nil
}

func deletePrefix(m map[string]any, prefix string) {
	for k := range m {
		if strings.HasPrefix(k, prefix) {
			delete(m, k)
		}
	}
}

func readLayer(r io.Reader) *layer {
	br := bufio.NewReaderSize(r, 1<<16)
	var src io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil
		}
		src = gz
	}
	// shortcut: layer zstd non supportati (docker save produce tar o gzip), vengono ignorati
	tr := tar.NewReader(src)
	l := &layer{entries: map[string]any{}}
	ok := false
	for {
		h, err := tr.Next()
		if err != nil {
			if !ok {
				return nil
			}
			return l // anche su errore a metà teniamo quanto letto
		}
		ok = true
		p := strings.TrimPrefix(strings.TrimPrefix(h.Name, "./"), "/")
		dir, base := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		switch {
		case base == ".wh..wh..opq":
			l.opaques = append(l.opaques, dir)
		case strings.HasPrefix(base, ".wh."):
			l.whiteouts = append(l.whiteouts, path.Join(dir, base[4:]))
		case h.Typeflag != tar.TypeReg:
		case wanted[p] || strings.HasPrefix(p, "var/lib/dpkg/status.d/"):
			b, _ := io.ReadAll(tr)
			l.entries[p] = string(b)
		case PkgManagers[p] != "":
			l.entries[p] = true
		// shortcut: cerca binari Go solo tra gli eseguibili > 1MB, per non leggere tutto il layer
		case h.Mode&0o111 != 0 && h.Size > 1_000_000:
			b, _ := io.ReadAll(tr)
			if gb := goBuildInfo(b); gb != nil {
				l.entries[p] = gb
			} else {
				l.entries[p] = nil // sovrascrive un eventuale binario Go dei layer inferiori
			}
		}
	}
}

func goBuildInfo(b []byte) *GoBin {
	bi, err := buildinfo.Read(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	return goBin(bi)
}

func goBin(bi *buildinfo.BuildInfo) *GoBin {
	gb := &GoBin{GoVersion: bi.GoVersion, Mods: map[string]string{}}
	for _, d := range bi.Deps {
		m := d
		if d.Replace != nil {
			m = d.Replace
			if m.Version == "" { // replace verso un path locale: versione non confrontabile
				continue
			}
		}
		if strings.HasPrefix(m.Version, "v") { // con un replace conta il modulo sostitutivo (come Trivy)
			gb.Mods[m.Path] = m.Version
		}
	}
	return gb
}
