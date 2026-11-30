#!/usr/bin/env python3
"""cvescan: scanner CVE per immagini Docker locali via OSV.dev, con TUI curses.

Copre: pacchetti OS Debian/Ubuntu/Alpine/Wolfi/Chainguard (anche distroless) e binari Go (moduli + stdlib).
Uso: cvescan.py [immagine]        TUI (con immagine: la scansiona subito)
     cvescan.py img > out.json    output JSON quando stdout non è un terminale
"""
import curses, json, locale, math, os, re, subprocess, sys, tarfile, tempfile, textwrap, threading, time
import urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor

OSV = "https://api.osv.dev/v1"
SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
WANTED = ("etc/os-release", "usr/lib/os-release", "var/lib/dpkg/status", "lib/apk/db/installed",
          "usr/lib/apk/db/installed")
GO_MAGIC = b"\xff Go buildinf:"
PKG_MANAGERS = {"usr/bin/apt-get": "apt", "sbin/apk": "apk", "usr/bin/apk": "apk"}
# urgency del Debian security tracker -> severità (stessa scelta di Trivy: il vendor prevale sul CVSS)
DEBIAN_URGENCY = {"unimportant": "LOW", "low": "LOW", "medium": "MEDIUM", "high": "HIGH"}


# ---------- estrazione filesystem dall'immagine ----------

def go_buildinfo(data):
    """Legge il buildinfo embedded di un binario Go -> (go_version, {module: version}) o None.
    shortcut: solo formato inline di Go >= 1.18; binari più vecchi vengono ignorati."""
    i = data.find(GO_MAGIC)
    if i < 0 or len(data) < i + 32 or not data[i + 15] & 2:
        return None
    pos, strs = i + 32, []
    for _ in range(2):
        n = shift = 0
        while True:  # uvarint
            b = data[pos]
            pos += 1
            n |= (b & 0x7F) << shift
            shift += 7
            if b < 0x80:
                break
        strs.append(data[pos:pos + n].decode("utf-8", "replace"))
        pos += n
    ver, mod = strs
    if len(mod) >= 33 and mod[-17] == "\n":
        mod = mod[16:-16]  # sentinelle attorno a modinfo
    mods, last = {}, None
    for f in (l.split("\t") for l in mod.splitlines()):
        if f[0] in ("mod", "dep") and len(f) >= 3:
            last = f[1]
            mods[last] = f[2]
        elif f[0] == "=>" and last:  # replace: nuova versione, o path locale senza versione
            if len(f) >= 3:
                mods[last] = f[2]
            else:
                mods.pop(last, None)
    return ver, {m: v for m, v in mods.items() if v.startswith("v")}


def image_files(image):
    """Ricostruisce, layer per layer, solo ciò che serve: os-release, db pacchetti, buildinfo dei binari Go."""
    files = {}
    with tempfile.TemporaryFile() as tmp:
        r = subprocess.run(["docker", "save", image], stdout=tmp, stderr=subprocess.PIPE, text=True)
        if r.returncode:
            raise RuntimeError(f"docker save {image}: {r.stderr.strip()}")
        tmp.seek(0)
        with tarfile.open(fileobj=tmp) as outer:
            manifest = json.load(outer.extractfile("manifest.json"))
            for layer in manifest[0]["Layers"]:
                with tarfile.open(fileobj=outer.extractfile(layer), mode="r:*") as lt:
                    for m in lt:
                        p = m.name.lstrip("./")
                        d, b = os.path.split(p)
                        if b == ".wh..wh..opq":  # opaque dir: cancella il contenuto dei layer precedenti
                            for k in [k for k in files if k.startswith(d + "/")]:
                                del files[k]
                        elif b.startswith(".wh."):
                            target = os.path.join(d, b[4:])
                            for k in [k for k in files if k == target or k.startswith(target + "/")]:
                                del files[k]
                        elif not m.isfile():
                            continue
                        elif p in WANTED or p.startswith("var/lib/dpkg/status.d/"):
                            files[p] = lt.extractfile(m).read().decode("utf-8", "replace")
                        elif p in PKG_MANAGERS:  # basta sapere che c'è (per il piano di correzione)
                            files[p] = ""
                        # shortcut: cerca binari Go solo tra gli eseguibili > 1MB, per non leggere tutto il layer
                        elif m.mode & 0o111 and m.size > 1_000_000:
                            bi = go_buildinfo(lt.extractfile(m).read())
                            if bi:
                                files[p] = bi
                            else:
                                files.pop(p, None)  # sovrascritto da un non-Go
    return files


# ---------- parsing ----------

def parse_os_release(text):
    kv = dict(l.split("=", 1) for l in text.splitlines() if "=" in l)
    return {k: v.strip('"') for k, v in kv.items()}


def ecosystem(osr):
    i, v = osr.get("ID", ""), osr.get("VERSION_ID", "")
    if i == "debian" and v:
        return f"Debian:{v.split('.')[0]}"
    if i == "ubuntu" and v:
        y, m = v.split(".")[:2]
        return f"Ubuntu:{v}:LTS" if int(y) % 2 == 0 and m == "04" else f"Ubuntu:{v}"
    if i == "alpine" and v:
        return "Alpine:v" + ".".join(v.split(".")[:2])
    return {"wolfi": "Wolfi", "chainguard": "Chainguard"}.get(i)  # rolling: ecosystem senza versione


def stanzas(text):
    for block in text.split("\n\n"):
        f, last = {}, None
        for line in block.splitlines():
            if line[:1] in (" ", "\t") and last:
                continue  # righe di continuazione (Description ecc.): non servono
            if ":" in line:
                last, val = line.split(":", 1)
                f[last] = val.strip()
        if f:
            yield f


def dpkg_packages(text):
    """-> {(source_name, source_version): set(binary_names)}; OSV indicizza Debian/Ubuntu per pacchetto sorgente."""
    out = {}
    for f in stanzas(text):
        if "Package" not in f or ("Status" in f and not f["Status"].endswith(" installed")):
            continue
        name, ver = f["Package"], f.get("Version", "")
        if "Source" in f:
            src = f["Source"].split(" ")
            name = src[0]
            if len(src) > 1:
                ver = src[1].strip("()")
        out.setdefault((name, ver), set()).add(f["Package"])
    return out


def apk_packages(text):
    out = {}
    for block in text.split("\n\n"):
        f = dict(l.split(":", 1) for l in block.splitlines() if l[1:2] == ":")
        if "P" in f:
            out.setdefault((f.get("o", f["P"]), f["V"]), set()).add(f["P"])
    return out


def collect(files):
    """-> (os_release, {(ecosystem, name, version): set(dove)})"""
    osr = parse_os_release(files.get("etc/os-release") or files.get("usr/lib/os-release") or "")
    eco, pkgs = ecosystem(osr), {}

    def add(found, e):
        for (n, v), where in found.items():
            pkgs.setdefault((e, n, v), set()).update(where)

    for p, t in files.items():
        if isinstance(t, tuple):
            gover, mods = t
            if gover.startswith("go"):
                add({("stdlib", gover[2:].split()[0]): {p}}, "Go")
            add({(m, v): {p} for m, v in mods.items()}, "Go")
        elif eco and (p == "var/lib/dpkg/status" or p.startswith("var/lib/dpkg/status.d/")):
            add(dpkg_packages(t), eco)
        elif eco and p.endswith("apk/db/installed"):
            add(apk_packages(t), eco)
    return osr, pkgs


# ---------- severità ----------

def cvss3_score(vector):
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        changed = m["S"] == "C"
        cia = {"H": 0.56, "L": 0.22, "N": 0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        expl = 8.22 * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]] * {"L": 0.77, "H": 0.44}[m["AC"]] \
            * pr * {"N": 0.85, "R": 0.62}[m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    x = min((1.08 if changed else 1) * (impact + expl), 10)
    i = round(x * 100000)  # roundup della spec CVSS 3.1
    return i / 100000 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10


def severity(vuln):
    best = None
    for s in vuln.get("severity", []):
        if s["type"] == "Ubuntu" and s["score"].upper() in SEVS:
            return s["score"].upper(), None
        if s["type"] == "CVSS_V3":
            sc = cvss3_score(s["score"])
            if sc is not None and (best is None or sc > best):
                best = sc
    # shortcut: i vettori CVSS v4 non vengono calcolati; si ripiega sull'etichetta testuale (es. GHSA)
    if best is None:
        label = str((vuln.get("database_specific") or {}).get("severity") or "").upper().replace("MODERATE", "MEDIUM")
        return (label if label in SEVS else "UNKNOWN"), None
    label = "CRITICAL" if best >= 9 else "HIGH" if best >= 7 else "MEDIUM" if best >= 4 else "LOW" if best > 0 else "UNKNOWN"
    return label, best


def affected_for(vuln, name, eco):
    return [a for a in vuln.get("affected", [])
            if a.get("package", {}).get("name") == name and a["package"].get("ecosystem") == eco]


def fixed_version(vuln, name, eco):
    for a in affected_for(vuln, name, eco):
        fixes = [e["fixed"] for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e]
        if fixes:
            return fixes[-1]
    return ""


def vendor_severity(vuln, name, eco):
    for a in affected_for(vuln, name, eco):
        urg = str((a.get("ecosystem_specific") or {}).get("urgency", "")).rstrip("*")
        if urg in DEBIAN_URGENCY:
            return DEBIAN_URGENCY[urg]
    return None


def semver_key(v):
    return tuple(int(x) for x in re.findall(r"\d+", v.split("-")[0].split("+")[0]))


def fix_plan(info, rows):
    """Piano di correzione dell'immagine -> lista di righe (commenti '#' e comandi)."""
    fixable = [r for r in rows if r["fixed"]]
    plan = [f"# Piano di correzione per {info['image']} ({info['os']})",
            f"# {len({r['id'] for r in fixable})} CVE correggibili su {len({r['id'] for r in rows})}", ""]
    osr = [r for r in fixable if r["eco"] != "Go"]
    if osr:
        bins = " ".join(sorted({b for r in osr for b in r["where"]}))
        plan.append(f"# Pacchetti OS ({osr[0]['eco']}): {len({r['id'] for r in osr})} CVE")
        pm = info.get("pkg_manager")
        if pm == "apt":
            plan.append(f"RUN apt-get update && apt-get install -y --only-upgrade {bins} && rm -rf /var/lib/apt/lists/*")
        elif pm == "apk":
            plan.append(f"RUN apk upgrade --no-cache {bins}")
        else:
            plan += ["# Nessun package manager nell'immagine (distroless/static): si corregge aggiornando la base.",
                     "# Fai il pull della versione più recente dell'immagine base indicata nel FROM, poi ricostruisci:",
                     "docker build --pull --no-cache -t <immagine> .", f"# Pacchetti da aggiornare: {bins}"]
        plan.append("")
    gor = [r for r in fixable if r["eco"] == "Go"]
    std = [r for r in gor if r["pkg"] == "stdlib"]
    if std:
        v = max((r["fixed"] for r in std), key=semver_key)
        plan += [f"# Toolchain Go: {len({r['id'] for r in std})} CVE nella stdlib, serve Go >= {v}",
                 f"go get toolchain@go{v}", f"# e nel Dockerfile: FROM golang:{v} (stage di build)", ""]
    mods = {}
    for r in gor:
        if r["pkg"] != "stdlib":
            fv = r["fixed"] if r["fixed"].startswith("v") else "v" + r["fixed"]
            if r["pkg"] not in mods or semver_key(fv) > semver_key(mods[r["pkg"]]):
                mods[r["pkg"]] = fv
    if mods:
        plan.append(f"# Moduli Go ({len(mods)}), nel repo del servizio:")
        plan += [f"go get {m}@{v}" for m, v in sorted(mods.items())] + ["go mod tidy", ""]
    if gor:
        plan += ["# Binari Go coinvolti: " + ", ".join(sorted({b for r in gor for b in r["where"]})), ""]
    nofix = sorted({r["id"] for r in rows if not r["fixed"]})
    if nofix:
        plan.append(f"# Senza fix disponibile ({len(nofix)}): " + ", ".join(nofix))
    return plan


def severity_aliases(vuln):
    """Alias da cui prendere la severità quando il record non ne ha (tipico di GO-xxxx e CGA-xxxx), in ordine di preferenza."""
    return sorted((a for a in vuln.get("aliases", []) if a.startswith(("GHSA-", "BIT-", "CVE-"))),
                  key=lambda a: ("GHSA-", "BIT-", "CVE-").index(a.split("-")[0] + "-"))


# ---------- OSV ----------

def post(url, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def get(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.load(r)


def get_or_empty(url):
    try:
        return get(url)
    except urllib.error.HTTPError:
        return {}


def scan(image, log=lambda m: print(m, file=sys.stderr)):
    log(f"Estraggo {image} ...")
    files = image_files(image)
    osr, pkgs = collect(files)
    ecos = sorted({k[0] for k in pkgs})
    info = {"image": image, "os": osr.get("PRETTY_NAME", "sconosciuto"), "ecosystems": ecos,
            "packages": len(pkgs), "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "pkg_manager": next((pm for p, pm in PKG_MANAGERS.items() if p in files), None)}
    if not pkgs:
        return info, []
    log(f"{len(pkgs)} pacchetti ({', '.join(ecos)}), interrogo OSV ...")
    keys = sorted(pkgs)
    hits = []  # (pkg_key, vuln_id)
    # shortcut: ignora next_page_token per pacchetti con >1000 vuln (mai visto in pratica)
    for i in range(0, len(keys), 1000):
        chunk = keys[i:i + 1000]
        res = post(f"{OSV}/querybatch", {"queries": [
            {"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]})
        for k, r in zip(chunk, res["results"]):
            hits += [(k, v["id"]) for v in r.get("vulns", [])]
    ids = sorted({v for _, v in hits})
    log(f"{len(ids)} vulnerabilità, scarico i dettagli ...")
    with ThreadPoolExecutor(16) as ex:
        details = dict(zip(ids, ex.map(lambda i: get(f"{OSV}/vulns/{i}"), ids)))
        aliases = sorted({a for d in details.values() if severity(d)[0] == "UNKNOWN" for a in severity_aliases(d)})
        extra = dict(zip(aliases, ex.map(lambda a: get_or_empty(f"{OSV}/vulns/{a}"), aliases)))
    rows = []
    for (eco, name, ver), vid in hits:
        d = details[vid]
        sev, score = severity(d)
        sev = vendor_severity(d, name, eco) or sev
        for a in severity_aliases(d) if sev == "UNKNOWN" else []:
            sev, score = severity(extra.get(a, {}))
            if sev != "UNKNOWN":
                break
        rows.append({"sev": sev, "score": score, "id": vid, "eco": eco, "pkg": name, "where": sorted(pkgs[(eco, name, ver)]),
                     "ver": ver, "fixed": fixed_version(d, name, eco),
                     "aliases": d.get("aliases", []) + d.get("upstream", []),
                     "summary": d.get("summary") or (d.get("details") or "").strip().split("\n")[0],
                     "details": d.get("details", ""), "refs": [r["url"] for r in d.get("references", [])]})
    rows.sort(key=lambda r: (SEVS.index(r["sev"]), -(r["score"] or 0), r["pkg"], r["id"]))
    return info, rows


# ---------- TUI ----------

SEV_COLOR = {"CRITICAL": curses.COLOR_MAGENTA, "HIGH": curses.COLOR_RED, "MEDIUM": curses.COLOR_YELLOW,
             "LOW": curses.COLOR_CYAN, "UNKNOWN": curses.COLOR_WHITE}
GREEN = len(SEVS) + 1
SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
HELP = " Tab/←→ pannello  ↑↓ PgUp/PgDn muovi  Invio scan  r riscan  s severità  f fixabili  / cerca  x correggi  e export  u aggiorna  q esci"


def sev_attr(sev):
    return curses.color_pair(SEVS.index(sev) + 1)


def list_images():
    out = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                         capture_output=True, text=True).stdout
    return [l for l in out.splitlines() if not l.startswith("<none>")]


class App:
    def __init__(self, scr, first=None):
        self.scr = scr
        self.images = list_images()
        if first and first not in self.images:
            self.images.insert(0, first)
        self.results = {}  # image -> (info, rows) | Exception
        self.status = {}   # image -> messaggio di avanzamento, finché la scansione gira
        self.isel = self.images.index(first) if first else 0
        self.itop = self.vsel = self.vtop = self.dscroll = self.focus = self.tick = 0
        self.min_sev, self.fixable, self.query, self.typing, self.msg = len(SEVS) - 1, False, "", None, ""
        self.show_plan = False
        if first:
            self.start_scan(first)

    def image(self):
        return self.images[self.isel] if self.images else None

    def start_scan(self, image):
        if not image or image in self.status:
            return
        self.status[image] = "avvio ..."

        def work():
            try:
                self.results[image] = scan(image, log=lambda m: self.status.__setitem__(image, m))
            except Exception as e:  # errore mostrato nel pannello, la TUI resta viva
                self.results[image] = e
            finally:
                self.status.pop(image, None)
        threading.Thread(target=work, daemon=True).start()

    def rows(self):
        r = self.results.get(self.image())
        if not isinstance(r, tuple):
            return []
        q = self.query.lower()
        return [x for x in r[1] if SEVS.index(x["sev"]) <= self.min_sev and (x["fixed"] or not self.fixable)
                and (not q or q in f"{x['id']} {x['pkg']} {' '.join(x['aliases'])} {x['summary']}".lower())]

    # --- primitive di disegno ---

    def put(self, y, x, s, attr=0, width=None):
        h, w = self.scr.getmaxyx()
        if not (0 <= y < h and 0 <= x < w):
            return
        if width is not None:
            s = s[:width].ljust(width)
        try:
            self.scr.addnstr(y, x, s, w - x, attr)
        except curses.error:
            pass  # scrivere sull'ultima cella dello schermo solleva errore anche se disegna

    def box(self, y, x, h, w, title, focused):
        a = curses.color_pair(GREEN) | curses.A_BOLD if focused else curses.A_DIM
        self.put(y, x, "╭" + "─" * (w - 2) + "╮", a)
        for i in range(1, h - 1):
            self.put(y + i, x, "│", a)
            self.put(y + i, x + w - 1, "│", a)
        self.put(y + h - 1, x, "╰" + "─" * (w - 2) + "╯", a)
        self.put(y, x + 2, f" {title} "[:w - 4], a)

    # --- pannelli ---

    def draw(self):
        self.scr.erase()
        H, W = self.scr.getmaxyx()
        if H < 20 or W < 100:
            self.put(0, 0, f"Terminale troppo piccolo ({W}x{H}): serve almeno 100x20")
            return
        lw = max(32, W // 4)
        sh, dh = 10, max(8, (H - 11) * 2 // 5)
        self.draw_images(0, 0, H - 1, lw)
        self.draw_summary(0, lw, sh, W - lw)
        self.draw_vulns(sh, lw, H - 1 - sh - dh, W - lw)
        self.draw_details(H - 1 - dh, lw, dh, W - lw)
        bar = f" / {self.typing}█   Invio conferma · Esc annulla" if self.typing is not None else self.msg or HELP
        self.put(H - 1, 0, bar, curses.A_REVERSE, W)

    def draw_images(self, y, x, h, w):
        self.box(y, x, h, w, f"Immagini locali ({len(self.images)})", self.focus == 0)
        if not self.images:
            self.put(y + 1, x + 2, "Nessuna immagine", curses.A_DIM)
            return
        body, nw = h - 2, w - 11
        self.itop = min(max(self.itop, self.isel - body + 1), self.isel)
        for i, img in enumerate(self.images[self.itop:self.itop + body]):
            idx, r = self.itop + i, self.results.get(img)
            if img in self.status:
                badge, battr = SPIN[self.tick % len(SPIN)], sev_attr("MEDIUM")
            elif isinstance(r, Exception) or (r and not r[0]["packages"]):
                badge, battr = "!", sev_attr("HIGH")
            elif r:
                c, hi = (sum(v["sev"] == s for v in r[1]) for s in ("CRITICAL", "HIGH"))
                badge, battr = (f"{c}C {hi}H", sev_attr("CRITICAL" if c else "HIGH") | curses.A_BOLD) if c + hi \
                    else ("✓", curses.color_pair(GREEN))
            else:
                badge, battr = "·", curses.A_DIM
            sel = idx == self.isel
            name = img if len(img) <= nw else "…" + img[-nw + 1:]
            self.put(y + 1 + i, x + 1, " " + name, curses.A_REVERSE if sel and self.focus == 0 else
                     curses.A_BOLD if sel else 0, nw + 1)
            self.put(y + 1 + i, x + w - 9, badge.rjust(7), battr)

    def draw_summary(self, y, x, h, w):
        img, a = self.image(), curses.A_BOLD
        self.box(y, x, h, w, "Riepilogo", False)
        r = self.results.get(img)

        def line(i, txt, attr=0):
            self.put(y + 1 + i, x + 2, txt, attr, w - 4)

        if img in self.status:
            return line(0, f"{SPIN[self.tick % len(SPIN)]} {img}: {self.status[img]}", sev_attr("MEDIUM") | a)
        if r is None:
            line(0, img or "", a)
            return line(1, "Non ancora scansionata: premi Invio", curses.A_DIM)
        if isinstance(r, Exception):
            line(0, img, a)
            return line(1, f"Errore: {r}", sev_attr("HIGH"))
        info, rows = r
        line(0, info["image"], a)
        line(1, f"OS: {info['os']}   ecosystem: {', '.join(info['ecosystems']) or '-'}   "
                f"pacchetti: {info['packages']}   scansione: {info['time']}")
        if not info["packages"]:
            return line(2, "Nessun pacchetto riconosciuto (OS supportati: Debian, Ubuntu, Alpine, Wolfi; binari Go)",
                        sev_attr("HIGH"))
        ids, fixed_ids = {v["id"] for v in rows}, {v["id"] for v in rows if v["fixed"]}
        occ = sum(len(v["where"]) for v in rows)
        line(2, f"CVE: {len(ids)}   con fix: {len(fixed_ids)}   senza fix: {len(ids - fixed_ids)}   "
                f"occorrenze per pacchetto: {occ} (il conteggio di Harbor/Trivy)")
        counts = [sum(v["sev"] == s for v in rows) for s in SEVS]
        barw = w - 4 - 17
        for i, (s, n) in enumerate(zip(SEVS, counts)):
            line(3 + i, f"{s:<10}{n:>5}", sev_attr(s) | a)
            self.put(y + 4 + i, x + 19, "█" * math.ceil(barw * n / max(max(counts), 1)) or "", sev_attr(s))

    def draw_vulns(self, y, x, h, w):
        rows = self.rows()
        flt = f"≥{SEVS[self.min_sev]}" + (" · solo fix" if self.fixable else "") + (f" · /{self.query}" if self.query else "")
        self.box(y, x, h, w, f"Vulnerabilità ({len(rows)})   filtro: {flt}", self.focus == 1)
        cols = [("SEVERITY", 11), ("CVSS", 6), ("ID", 25), ("TIPO", 8), ("PACKAGE", 24), ("INSTALLED", 19), ("FIXED", 19)]
        self.put(y + 1, x + 2, "".join(n.ljust(c) for n, c in cols) + "SUMMARY", curses.A_BOLD | curses.A_UNDERLINE, w - 4)
        body = h - 3
        if not rows:
            r = self.results.get(self.image())
            if isinstance(r, tuple) and r[0]["packages"]:
                self.put(y + 3, x + 4, "✓ Nessuna vulnerabilità con questi filtri", curses.color_pair(GREEN) | curses.A_BOLD)
            return
        self.vsel = max(0, min(self.vsel, len(rows) - 1))
        self.vtop = min(max(self.vtop, self.vsel - body + 1), self.vsel)
        fixcol = sum(c for _, c in cols[:-1])
        for i, r in enumerate(rows[self.vtop:self.vtop + body]):
            sel = self.vtop + i == self.vsel
            base = curses.A_REVERSE if sel and self.focus == 1 else curses.A_BOLD if sel else 0
            vals = ["", f"{r['score']:.1f}" if r["score"] else "", r["id"], r["eco"].split(":")[0].lower(),
                    r["pkg"], r["ver"], r["fixed"] or "-"]
            line = "".join(v[:c - 1].ljust(c) for v, (_, c) in zip(vals, cols)) + r["summary"]
            self.put(y + 2 + i, x + 2, line, base, w - 4)
            self.put(y + 2 + i, x + 2, f"● {r['sev']}", base | sev_attr(r["sev"]))
            if r["fixed"] and fixcol < w - 4:
                self.put(y + 2 + i, x + 2 + fixcol, r["fixed"][:min(18, w - 5 - fixcol)], base | curses.color_pair(GREEN))

    def draw_details(self, y, x, h, w):
        res, tw = self.results.get(self.image()), w - 4
        if self.show_plan and isinstance(res, tuple):
            self.box(y, x, h, w, "Piano di correzione   (x torna al dettaglio, e salva su file)", self.focus == 2)
            lines = [(l, curses.A_DIM if l.startswith("#") else curses.color_pair(GREEN) | curses.A_BOLD)
                     for l in fix_plan(*res)]
            return self.draw_lines(y, x, h, tw, lines)
        self.box(y, x, h, w, "Dettaglio   (x piano di correzione)", self.focus == 2)
        rows = self.rows()
        if not rows:
            return
        r = rows[self.vsel]
        lines = [(f"{r['id']}   {r['sev']} {r['score'] or ''}", sev_attr(r["sev"]) | curses.A_BOLD),
                 (f"Pacchetto:  {r['pkg']} {r['ver']}   [{r['eco']}]", 0),
                 (f"Trovato in: {', '.join(r['where'])}", 0),
                 (f"Fix:        {r['fixed'] or 'nessun fix disponibile'}",
                  curses.color_pair(GREEN) if r["fixed"] else sev_attr("HIGH")),
                 (f"Alias:      {', '.join(r['aliases']) or '-'}", 0), ("", 0)]
        for para in (r["details"] or r["summary"] or "").splitlines():
            lines += [(l, 0) for l in textwrap.wrap(para, tw) or [""]]
        lines += [("", 0), ("Riferimenti:", curses.A_BOLD)] + [(f"  {u}", curses.A_DIM) for u in r["refs"]]
        self.draw_lines(y, x, h, tw, lines)

    def draw_lines(self, y, x, h, tw, lines):
        self.dscroll = max(0, min(self.dscroll, len(lines) - (h - 2)))
        for i, (txt, a) in enumerate(lines[self.dscroll:self.dscroll + h - 2]):
            self.put(y + 1 + i, x + 2, txt, a, tw)

    # --- input ---

    def move(self, d):
        if self.focus == 0 and self.images:
            self.isel = max(0, min(self.isel + d, len(self.images) - 1))
            self.vsel = self.vtop = self.dscroll = 0
        elif self.focus == 1:
            self.vsel, self.dscroll = max(0, self.vsel + d), 0  # limite superiore applicato in draw
        else:
            self.dscroll = max(0, self.dscroll + d)

    def export(self):
        img, r = self.image(), self.results.get(self.image())
        if not isinstance(r, tuple):
            self.msg = " Niente da esportare: scansiona prima l'immagine"
            return
        fn = "cvescan-" + re.sub(r"[^\w.-]+", "_", img) + ".json"
        with open(fn, "w") as f:
            json.dump({"info": r[0], "vulns": r[1]}, f, indent=1)
        with open(fn[:-5] + "-fix.txt", "w") as f:
            f.write("\n".join(fix_plan(*r)) + "\n")
        self.msg = f" Esportati {os.path.abspath(fn)} e {fn[:-5]}-fix.txt"

    def key(self, k):
        self.msg = ""
        if self.typing is not None:
            if k in ("\n", "\r", curses.KEY_ENTER):
                self.query, self.typing, self.vsel = self.typing, None, 0
            elif k == "\x1b":
                self.typing = None
            elif k in ("\x7f", "\b", curses.KEY_BACKSPACE):
                self.typing = self.typing[:-1]
            elif isinstance(k, str) and k.isprintable():
                self.typing += k
            return True
        page = max(1, self.scr.getmaxyx()[0] // 3)
        moves = {curses.KEY_DOWN: 1, "j": 1, curses.KEY_UP: -1, "k": -1, curses.KEY_NPAGE: page,
                 curses.KEY_PPAGE: -page, curses.KEY_HOME: -10**9, "g": -10**9, curses.KEY_END: 10**9, "G": 10**9}
        if k == "q":
            return False
        if k in moves:
            self.move(moves[k])
        elif k in ("\t", curses.KEY_RIGHT, "l"):
            self.focus = (self.focus + 1) % 3
        elif k in (curses.KEY_BTAB, curses.KEY_LEFT, "h"):
            self.focus = (self.focus - 1) % 3
        elif k in ("\n", "\r", curses.KEY_ENTER):
            if self.focus == 0 and self.image() not in self.results:
                self.start_scan(self.image())
            else:
                self.focus = min(self.focus + 1, 2)
        elif k == "r":
            self.start_scan(self.image())
        elif k == "s":
            self.min_sev, self.vsel = (self.min_sev - 1) % len(SEVS), 0
        elif k == "f":
            self.fixable, self.vsel = not self.fixable, 0
        elif k == "/":
            self.typing = self.query
        elif k == "\x1b":
            self.query = ""
        elif k == "x":
            self.show_plan, self.dscroll = not self.show_plan, 0
        elif k == "e":
            self.export()
        elif k == "u":
            cur = self.image()
            self.images = list_images() or self.images
            self.isel = self.images.index(cur) if cur in self.images else 0
        return True


def tui(scr, first):
    curses.curs_set(0)
    curses.use_default_colors()
    for i, s in enumerate(SEVS, 1):
        curses.init_pair(i, SEV_COLOR[s], -1)
    curses.init_pair(GREEN, curses.COLOR_GREEN, -1)
    scr.timeout(120)  # ridisegno periodico: spinner e risultati delle scansioni in background
    app = App(scr, first)
    while True:
        app.tick += 1
        app.draw()
        scr.refresh()
        try:
            k = scr.get_wch()
        except curses.error:
            continue
        if not app.key(k):
            return


def main():
    image = sys.argv[1] if len(sys.argv) > 1 else None
    if image and not sys.stdout.isatty():  # output pipe-able: JSON
        info, rows = scan(image)
        if not info["packages"]:
            sys.exit(f"Nessun pacchetto riconosciuto in {image} ({info['os']})")
        return json.dump({"info": info, "vulns": rows}, sys.stdout, indent=1)
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")
    curses.wrapper(tui, image)


if __name__ == "__main__":
    main()
