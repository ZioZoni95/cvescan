# cvescan

Scanner CVE per immagini Docker locali e per il PC (pacchetti apt): estrae i pacchetti (dpkg, apk, binari Go, anche distroless) e li confronta con [OSV.dev](https://osv.dev). TUI e app desktop.

## Installazione

Servono Go 1.26+ e Docker. Per la GUI anche `gcc libgtk-3-dev libwebkit2gtk-4.1-dev`.

    make install     # binari in ~/.local/bin e voce "cvescan" nel menu applicazioni
    make uninstall
    make test

## Uso

    cvescan                      # TUI
    cvescan <immagine>           # TUI, scansiona subito
    cvescan questo-pc            # i pacchetti installati sul PC
    cvescan <immagine> > r.json  # report JSON (CI)
    cvescan-gui gui              # app desktop

## Nella GUI

- **Panoramica, Immagini, Immagini corrette** (tag `-patched` / `-cvefix`).
- **Questo PC**: controlla i pacchetti installati. «Anteprima» simula l'aggiornamento con apt; dopo la conferma e la password (`pkexec`) aggiorna solo quei pacchetti, senza rimuoverne, e riscansiona. I kernel più vecchi di quello in uso si possono rimuovere con un pulsante e una conferma a parte. Anche i bollettini tengono conto del PC.
- **Accetta il rischio** (clic su una CVE): con motivo e scadenza, per un repository o per tutte le immagini.
- **Correggi**: modifiche ai sorgenti con anteprima (`go.mod`, `Dockerfile`), copia corretta dell'immagine (solo apt/apk), oppure cambio del `FROM` nei progetti che usano un'immagine base. Non fa commit né push.
- **Bollettini**: usa fonti e filtri del `cve_bot` (cartella scelta nell'app), senza inviare nulla su Telegram.
- **Icona nella barra**: chiudendo la finestra cvescan resta nella barra di sistema e controlla i bollettini ogni 30 minuti. Dal menu dell'icona: Apri, Controlla ora, Avvia al login, Esci. Con «Avvia al login» cvescan parte all'accesso già nella barra, senza finestra (`cvescan-gui gui --hidden`). Senza una barra che mostri le icone (su GNOME serve l'estensione AppIndicator) la finestra si chiude normalmente.
- **Notifiche**: quando arrivano bollettini nuovi compare una notifica desktop (prima quelli che ti riguardano). Con «Avvisami anche ad app chiusa» un timer systemd (`cvescan-notify`, ogni 30 minuti) esegue `cvescan-gui notify`.

## File

| Percorso | Contenuto |
|---|---|
| `~/.config/cvescan/ignore.json` | CVE accettate |
| `~/.config/cvescan/projects.json` | cartella di progetto per immagine |
| `~/.config/cvescan/bot_dir`, `theme` | cartella del bot, tema |
| `~/.cache/cvescan/` | scansioni e bollettini (si può cancellare) |

## Limiti

- Del PC controlla solo i pacchetti apt/dpkg (non snap, flatpak, pip, npm). I pacchetti di repository di terzi possono non avere dati su OSV.
- I bollettini si abbinano per codice CVE, non per nome del prodotto.
- La build di verifica usa la cartella scelta come contesto, senza build-arg né secret.
- cvescan non sa quali tag esistono nel tuo registry.
- I conteggi possono differire da Trivy/Harbor: le fonti sono diverse.
