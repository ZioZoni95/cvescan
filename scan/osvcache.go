package scan

// Copia su disco dei record OSV: su un PC sono migliaia, quelli del kernel da 500 KB l'uno e il server non li
// comprime. Si riscaricano solo quelli modificati.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// var: i test la spengono o la spostano. Vuota = nessuna cache.
// shortcut: i record non più usati restano; si possono cancellare con tutta ~/.cache/cvescan.
var osvCache = func() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "cvescan", "osv")
}()

// aliasTTL: per gli alias non si conosce la data di modifica, quindi la copia vale una settimana.
const aliasTTL = 7 * 24 * time.Hour

func cachedVuln(id, modified string) *osvVuln {
	if osvCache == "" {
		return nil
	}
	f, err := os.Open(filepath.Join(osvCache, SafeName(id)+".json.gz"))
	if err != nil {
		return nil
	}
	defer f.Close()
	if modified == "" {
		if st, err := f.Stat(); err != nil || time.Since(st.ModTime()) > aliasTTL {
			return nil
		}
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	v := &osvVuln{}
	if json.NewDecoder(z).Decode(v) != nil || modified != "" && !sameTime(v.Modified, modified) {
		return nil
	}
	return v
}

// sameTime: querybatch dà i microsecondi, il record i nanosecondi.
func sameTime(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	return errA == nil && errB == nil && ta.Truncate(time.Microsecond).Equal(tb.Truncate(time.Microsecond))
}

// storeVuln: un errore di scrittura costa solo un nuovo download.
func storeVuln(id string, body []byte) {
	if osvCache == "" || os.MkdirAll(osvCache, 0o755) != nil {
		return
	}
	tmp, err := os.CreateTemp(osvCache, "*.tmp")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name()) // dopo il rename non esiste più
	z, _ := gzip.NewWriterLevel(tmp, gzip.BestSpeed)
	_, err = z.Write(body)
	if z.Close() == nil && tmp.Close() == nil && err == nil {
		os.Rename(tmp.Name(), filepath.Join(osvCache, SafeName(id)+".json.gz"))
	}
}

func getVuln(id, modified string) (v *osvVuln, err error) {
	if v = cachedVuln(id, modified); v != nil {
		return v, nil
	}
	for try := 0; try < 3; try++ {
		if v, err = getVulnOnce(id); err == nil {
			return v, nil
		}
		if strings.HasSuffix(err.Error(), "HTTP 404") {
			break
		}
		time.Sleep(time.Duration(try+1) * time.Second)
	}
	return nil, err
}

func getVulnOnce(id string) (*osvVuln, error) {
	resp, err := httpc.Get(osvURL + "/vulns/" + id)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV %s: HTTP %d", id, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	v := &osvVuln{}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(v); err != nil {
		return nil, err
	}
	storeVuln(id, body)
	return v, nil
}
