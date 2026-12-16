<div align="center">

<img src="gui/icon.svg" width="96" alt="">

# cvescan

**Trova e correggi le CVE delle tue immagini Docker e del tuo PC.**

App desktop e TUI in Go · dati da [OSV.dev](https://osv.dev) · tutto in locale

![Panoramica di cvescan (dati di esempio)](docs/panoramica.png)

<sub>Schermata con dati di esempio.</sub>

</div>

## Cosa fa

- **Scansiona** le immagini Docker locali (dpkg, apk, binari Go, anche distroless) e il PC (pacchetti apt, Python, npm, programmi Go).
- **Corregge con anteprima**: nulla cambia senza la tua conferma.
- **Avvisa** quando escono bollettini che ti riguardano, anche dalla barra di sistema.

A OSV.dev vengono inviati solo nomi e versioni dei pacchetti (compresi quelli dei progetti nella tua home).

## Installazione

Servono Go 1.26+ e Docker. Per la GUI anche `gcc libgtk-3-dev libwebkit2gtk-4.1-dev`.

    git clone https://github.com/ZioZoni95/cvescan && cd cvescan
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
- **Questo PC**: controlla i pacchetti installati. «Anteprima» simula l'aggiornamento con apt; dopo la conferma e la password (`pkexec`) aggiorna solo quei pacchetti, senza rimuoverne, e riscansiona. Nella tabella delle CVE correggibili si può aggiornare anche un solo pacchetto apt; per npm e Python c'è «Copia comando». I kernel più vecchi di quello in uso si possono rimuovere con un pulsante e una conferma a parte. Anche i bollettini tengono conto del PC.
- **Accetta il rischio** (clic su una CVE): con motivo e scadenza, per un repository o per tutte le immagini.
- **Correggi**: modifiche ai sorgenti con anteprima (`go.mod`, `Dockerfile`), copia corretta dell'immagine (solo apt/apk), oppure cambio del `FROM` nei progetti che usano un'immagine base. Non fa commit né push.
- **Bollettini** (facoltativo): richiede un `cve_bot` Python separato, non incluso; cvescan ne riusa le fonti e i filtri definiti nel codice (non le variabili d'ambiente), senza inviare nulla su Telegram.
- **Icona nella barra**: chiudendo la finestra cvescan resta nella barra di sistema e controlla i bollettini ogni 30 minuti. Dal menu dell'icona: Apri, Controlla ora, Avvia al login, Esci. Con «Avvia al login» cvescan parte all'accesso già nella barra, senza finestra (`cvescan-gui gui --hidden`). Senza una barra che mostri le icone (su GNOME serve l'estensione AppIndicator) la finestra si chiude normalmente.
- **Notifiche**: quando arrivano bollettini nuovi compare una notifica desktop (prima quelli che ti riguardano). Con «Avvisami anche ad app chiusa» un timer systemd (`cvescan-notify`, ogni 30 minuti) esegue `cvescan-gui notify`.

## File

| Percorso | Contenuto |
|---|---|
| `~/.config/cvescan/ignore.json` | CVE accettate |
| `~/.config/cvescan/projects.json` | cartella di progetto per immagine |
| `~/.config/cvescan/bot_dir`, `theme` | cartella del bot, tema |
| `~/.cache/cvescan/` | scansioni, bollettini e record OSV scaricati (si può cancellare) |

## Limiti

- Del PC controlla i pacchetti apt/dpkg, i pacchetti Python e npm e i binari Go in home (esclusi i download e gli ambienti Python rotti), `/usr/local` e `/opt` (non snap, flatpak, jar, gem, crate). Con apt aggiorna solo i primi; per gli altri indica dove sono. I pacchetti di repository di terzi possono non avere dati su OSV.
- I bollettini si abbinano per codice CVE, non per nome del prodotto.
- La build di verifica usa la cartella scelta come contesto, senza build-arg né secret.
- cvescan non sa quali tag esistono nel tuo registry.
- I conteggi possono differire da Trivy/Harbor: le fonti sono diverse.

## Prossimi passi

- [ ] «Ti riguarda» e notifiche: ignorare per le immagini i bollettini del kernel che toccano solo gli header (`linux-libc-dev`): oggi sono falsi allarmi.
- [ ] Titoli dei bollettini del kernel senza la frase iniziale ripetuta.
- [ ] Questo PC → Correggi: il pulsante «Anteprima» sopra il risultato.
- [ ] Schede e riquadri con lo stesso conteggio delle CVE (oggi la scheda conta le occorrenze per versione).
- [ ] Immagini non supportate indicate come tali, non come «Errore».
- [ ] Panoramica: header del kernel separati, per non schiacciare le altre barre.
- [ ] Più avanti: supporto Fedora/Red Hat (rpm), accettazione di più CVE insieme.
