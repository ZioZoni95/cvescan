# cvescan

Scanner CVE per immagini Docker locali: estrae i pacchetti (dpkg, apk, binari Go, anche distroless) e li confronta con [OSV.dev](https://osv.dev). TUI e app desktop.

## Installazione

Servono Go 1.26+ e Docker. Per la GUI anche `gcc libgtk-3-dev libwebkit2gtk-4.1-dev`.

    make install     # binari in ~/.local/bin e voce "cvescan" nel menu applicazioni
    make uninstall
    make test

## Uso

    cvescan                      # TUI
    cvescan <immagine>           # TUI, scansiona subito
    cvescan <immagine> > r.json  # report JSON (CI)
    cvescan-gui gui              # app desktop

## Nella GUI

- **Panoramica, Immagini, Immagini corrette** (tag `-patched` / `-cvefix`).
- **Accetta il rischio** (clic su una CVE): con motivo e scadenza, per un repository o per tutte le immagini.
- **Correggi**: modifiche ai sorgenti con anteprima (`go.mod`, `Dockerfile`), copia corretta dell'immagine (solo apt/apk), oppure cambio del `FROM` nei progetti che usano un'immagine base. Non fa commit né push.
- **Bollettini**: usa fonti e filtri del `cve_bot` (cartella scelta nell'app), senza inviare nulla su Telegram.

## File

| Percorso | Contenuto |
|---|---|
| `~/.config/cvescan/ignore.json` | CVE accettate |
| `~/.config/cvescan/projects.json` | cartella di progetto per immagine |
| `~/.config/cvescan/bot_dir`, `theme` | cartella del bot, tema |
| `~/.cache/cvescan/` | scansioni e bollettini (si può cancellare) |

## Limiti

- La build di verifica usa la cartella scelta come contesto, senza build-arg né secret.
- cvescan non sa quali tag esistono nel tuo registry.
- I conteggi possono differire da Trivy/Harbor: le fonti sono diverse.
