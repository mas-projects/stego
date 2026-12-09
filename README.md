# 🦕 stego

Cifra i file di una cartella **sul posto**: al posto degli originali restano solo file `.age` illeggibili, che puoi spostare dove vuoi (Google Drive, chiavetta USB, Backblaze, NAS…). Nessun servizio, nessuna sincronizzazione, nessuna dipendenza dalla destinazione.

Il nome viene dallo Stegosauro: in greco *stegos* significa "coperto".

## Crittografia

stego non inventa nulla: usa la libreria **age** di Filippo Valsorda (ex responsabile della crittografia di Go in Google), con un formato pubblico e già sottoposto ad audit.

| Elemento | Scelta |
|---|---|
| Chiavi | Ibride post-quantum ML-KEM-768 + X25519 (`age1pq1…`): i file restano al sicuro anche da un futuro computer quantistico |
| Cifratura file | ChaCha20-Poly1305, a blocchi da 64 KiB autenticati (costruzione STREAM) |
| Integrità | Ogni blocco è autenticato; manomissioni e troncamenti vengono rilevati |
| Chiave privata | Protetta da passphrase con scrypt (costo 2^20: circa 1 GiB di RAM e qualche secondo a ogni `unlock`/`ls`, per rendere lentissimo indovinare la passphrase se `stego.key` viene rubato) |
| Nomi dei file | Cifrati: su disco solo nomi casuali da 128 bit (`k3jq….age`) |
| Sottocartelle | Appiattite: anche la struttura delle cartelle è cifrata |

Per **cifrare** basta la chiave pubblica (`stego.pub`); per **decifrare** servono la chiave privata (`stego.key`) **e** la passphrase.

## Installazione

**Mac (e Linux con Homebrew):**

```
brew install mas-projects/tap/stego
```

**Tutti gli altri sistemi:** scarica dalla [pagina delle release](https://github.com/mas-projects/stego/releases/latest) l'archivio giusto, più `checksums.txt` e `checksums.txt.sigstore.json`:

| Sistema | Archivio |
|---|---|
| Windows | `stego_<versione>_windows_amd64.zip` |
| Linux | `stego_<versione>_linux_amd64.tar.gz` (o `arm64`) |
| Android (Termux) | `stego_<versione>_android_arm64.tar.gz` |
| iPhone (iSH) | `stego_<versione>_linux_386.tar.gz` |
| Mac senza Homebrew | `stego_<versione>_darwin_arm64.tar.gz` (Apple Silicon) o `darwin_amd64` (Intel) |

**Verifica prima di usarlo.** Un binario modificato potrebbe mandare altrove i tuoi file: controlla che sia quello costruito da questo repository. Serve [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (`brew install cosign`):

```
V=0.3.0   # la versione scaricata
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/mas-projects/stego/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 -c --ignore-missing checksums.txt    # Linux: sha256sum -c --ignore-missing checksums.txt
```

Entrambi devono rispondere OK. In alternativa, con la CLI di GitHub: `gh attestation verify <archivio> --repo mas-projects/stego`.

Sul telefono verifica sul computer e copia poi il binario già controllato. Le build sono riproducibili: compilando dallo stesso tag si ottengono gli stessi identici file.

Il binario per Mac non è firmato da Apple: Homebrew toglie da solo il blocco di Gatekeeper; se lo scarichi a mano, dopo averlo verificato: `xattr -d com.apple.quarantine stego`.

## Compilazione dal codice

Serve Go 1.26 o superiore (`brew install go`); `go.mod` richiede il toolchain 1.27.4, che Go scarica da solo.

```
cd stego
go mod download      # dipendenze verificate con go.sum
go build -o stego ./cmd/stego
```

Binari per gli altri dispositivi, compilati dal Mac:

```
GOOS=windows GOARCH=amd64 go build -o stego.exe ./cmd/stego
GOOS=darwin  GOARCH=arm64 go build -o stego-mac ./cmd/stego
GOOS=android GOARCH=arm64 go build -o stego-android ./cmd/stego   # Termux
GOOS=linux   GOARCH=386   go build -o stego-ish ./cmd/stego       # iSH su iPhone
```

## Uso

```
stego keygen                    # 1. crea le chiavi (una sola volta)
stego lock ~/Segreti            # 2. cifra: gli originali vengono cancellati
                                # 3. sposta i file .age dove vuoi
stego ls ~/Segreti              # 4. elenca il contenuto senza decifrare i file
stego verify ~/Drive/Segreti    #    controlla una copia: decifra tutto in memoria, non scrive nulla
stego unlock -rm ~/Segreti      # 5. decifra e cancella i .age
stego unlock -o ~/Ripristino ~/Download/backup
```

Le opzioni possono stare prima o dopo i percorsi (`stego lock ~/Segreti -n`). Un percorso che inizia con `-` va dopo `--`: `stego lock -- -strano`. Opzioni utili:

- `lock -n`: prova a vuoto, mostra cosa verrebbe cifrato.
- `lock -keep`: cifra senza cancellare gli originali.
- `lock -no-pad`: niente padding (vedi sotto): il file `.age` rivela la dimensione esatta dell'originale.
- `lock -names`: tiene il nome originale (`contratto.pdf` → `contratto.pdf.age`) e la struttura delle cartelle, così trovi e decifri un solo file senza `ls`. I nomi diventano visibili a chi vede la cartella (vedi "Modello di minaccia"). Un `.age` esistente con lo stesso nome non viene mai sovrascritto: quel file viene saltato e l'originale resta.
- `unlock -force`: sovrascrive i file esistenti.
- `-k FILE`: usa una chiave in un percorso diverso da quello predefinito.
- `-passphrase-file FILE` (`keygen`, `unlock`, `ls`, `verify`): legge la passphrase da un file invece che dal terminale, utile negli script; `-` legge da stdin. Il file deve essere leggibile solo da te (`chmod 600`). La variabile `STEGO_PASSPHRASE` non è più supportata.

Percorso predefinito delle chiavi: `~/Library/Application Support/stego` (Mac), `%AppData%\stego` (Windows), `~/.config/stego` (Linux, Termux, iSH).

## Output

Esempio di output:

```
🦕 stego 0.4.0 · lock
🔑 key 8baf-e12b-3810-e41a-c1a2

🔒 Documenti/contratto.pdf  → k43chqa7fsyp3oitp5wm5y2uku.age
🔒 Foto/2024/IMG_0001.jpg   → s7d72zooztvudzkqwz2h7ebx6q.age

2 file(s) encrypted
```

- Emoji e colori si attivano da soli quando il terminale li supporta: macOS, Linux, Termux, iSH, Windows Terminal, VS Code.
- Il vecchio prompt di Windows (`cmd.exe` classico), le pipe e la console Linux ricevono testo semplice: `[lock]`, `[FAIL]`…
- Per forzare la modalità: `STEGO_PLAIN=1` per il testo semplice, `STEGO_FANCY=1` per le emoji, `NO_COLOR=1` per togliere i colori.
- Il codice di uscita è 0 se tutto è andato bene, 1 se almeno un file è fallito: utile negli script.

## Telefono

- **Android:** vedi sotto.
- **iPhone:** nell'app iSH copia il binario `stego` dell'archivio `linux_386` e `stego.pub`. iSH è lento (emula x86): va bene per documenti, non per gigabyte di foto.

Sul telefono tieni **solo** `stego.pub`: può cifrare ma non decifrare. Se perdi il telefono, i file restano al sicuro.

### Android (Termux)

1. Installa **Termux da F-Droid** (https://f-droid.org) o dalle [release ufficiali](https://github.com/termux/termux-app/releases) (`.apk` con `arm64-v8a`). Non quello del Play Store: è vecchio.
2. Una volta sola, in Termux: `termux-setup-storage` e concedi l'accesso ai file.
3. Aggiorna Termux e aspetta che torni il prompt `$`, rispondendo alle domande se compaiono (Invio accetta la scelta proposta):

   ```sh
   pkg upgrade
   ```

   Va fatto da solo: se le righe seguenti fossero incollate insieme, una sua domanda le consumerebbe come risposte.
4. Installa o aggiorna stego incollando questo blocco (scarica l'ultima versione, controlla il checksum, installa):

   ```sh
   u=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/mas-projects/stego/releases/latest)
   v=${u##*/v}
   cd ~
   curl -fLO "https://github.com/mas-projects/stego/releases/download/v$v/stego_${v}_android_arm64.tar.gz"
   curl -fLO "https://github.com/mas-projects/stego/releases/download/v$v/checksums.txt"
   grep android_arm64 checksums.txt | sha256sum -c - \
     && tar -xzf "stego_${v}_android_arm64.tar.gz" stego \
     && mv stego "$PREFIX/bin/" \
     && stego version
   rm -f "stego_${v}_android_arm64.tar.gz" checksums.txt
   ```

   Deve stampare `...: OK` e poi la versione. Se il checksum non torna, stego non viene installato.
5. Una volta sola: metti `stego.pub` nella cartella Download del telefono, poi (sostituisci l'impronta con la tua):

   ```sh
   mkdir -p ~/.config/stego
   cp ~/storage/downloads/stego.pub ~/.config/stego/
   echo 'export STEGO_EXPECT=xxxx-xxxx-xxxx-xxxx-xxxx' >> ~/.bashrc
   source ~/.bashrc
   stego lock -n ~/storage/shared/Download
   ```

   La riga `key` deve mostrare la tua impronta. Cifra ad esempio `~/storage/shared/Segreti`.

Su Samsung, se con la tastiera aperta non vedi l'output dei comandi, usa Gboard come tastiera.

## Impronta della chiave

`keygen` stampa un'impronta della chiave, ad esempio `8baf-e12b-3810-e41a-c1a2`; `lock`, `unlock` e `ls` la mostrano a ogni avvio. Annotala in un posto sicuro (ad esempio il password manager).

Se qualcuno sostituisce `stego.pub` con la sua chiave, i file cifrati da quel momento li legge lui e non tu, e gli originali vengono cancellati. Per impedirlo, fissa l'impronta attesa: `lock` rifiuta di partire se la chiave è diversa, prima di toccare qualunque file.

```
stego lock -expect 8baf-e12b-3810-e41a-c1a2 ~/Segreti
export STEGO_EXPECT=8baf-e12b-3810-e41a-c1a2   # oppure, una volta per tutte, nel profilo della shell
```

Su un nuovo dispositivo controlla che l'impronta mostrata da `stego lock -n` sia quella annotata.

## Modello di minaccia

**Da cosa ti protegge stego**

- Chi ottiene i file `.age` (un account Drive violato, una chiavetta persa, un backup copiato) non legge né il contenuto né i nomi dei file né la struttura delle cartelle (salvo `lock -names`), e conosce solo la dimensione approssimativa (padding).
- Neanche in futuro, con un computer quantistico: le chiavi sono ibride post-quantum.
- Un file `.age` manomesso, troncato o sostituito con dati casuali viene rifiutato; `stego verify` lo scopre senza scrivere nulla.
- Un file `.age` costruito apposta da qualcuno non può scrivere fuori dalla cartella di destinazione (nemmeno con link simbolici o nomi come `../`), non sovrascrive altri `.age`, non dà permessi larghi ai file e non può manipolare il terminale con sequenze di escape.
- Un `stego.pub` sostituito viene scoperto dall'impronta, e bloccato con `-expect` / `STEGO_EXPECT`.
- Un `stego.key` rubato non basta: serve la passphrase, e ogni tentativo costa circa 1 GiB di RAM e qualche secondo.
- Durante `lock` e `unlock` un'interruzione (Ctrl-C) non lascia copie in chiaro; un file sostituito o con più hard link non viene cancellato.

**Da cosa NON ti protegge**

- **Un dispositivo compromesso.** Un malware o un keylogger sul computer dove decifri vede i file e la passphrase. stego protegge i file *a riposo*, non un sistema già violato.
- **Chi ha `stego.pub` può creare file `.age` validi.** age non firma i file: un `.age` non prova chi l'ha creato. stego impedisce che un file del genere faccia danni, ma non può dirti se il *contenuto* è tuo. Tratta `stego.pub` come semi-segreta e controlla i file decifrati che non ti aspetti.
- **Una passphrase debole.** Con `stego.key` e una passphrase indovinabile, i file sono leggibili.
- **La perdita delle chiavi.** Senza `stego.key` e passphrase nessuno, nemmeno tu, recupera i file.
- **I resti degli originali su disco.** Su SSD e telefoni i file cancellati possono restare leggibili: serve la cifratura del disco (FileVault, BitLocker).
- **Alcuni metadati**: il numero dei file, la loro dimensione approssimativa e le date dei file `.age`.
- **I nomi, con `lock -names`.** Chi vede la cartella (anche il fornitore del cloud) legge i nomi dei file e delle cartelle: un nome come `diagnosi-2026.pdf` dice già molto. Il contenuto resta cifrato.

## Sicurezza: cosa sapere

1. **Backup della chiave.** Se perdi `stego.key` o la passphrase, nessuno potrà più recuperare i file, nemmeno tu. Tieni 2 copie di `stego.key` offline (ad esempio una chiavetta in cassaforte e il password manager) e **non** metterla nella stessa destinazione dei file `.age`.
2. **Passphrase.** Almeno 12 caratteri, meglio 5–6 parole casuali. Non passarla mai come variabile d'ambiente o argomento: resta nella history della shell ed è visibile ad altri processi.
3. **Cancellazione degli originali.** Su SSD e telefoni nessun programma può garantire la sovrascrittura fisica dei dati cancellati. La protezione vera è la **cifratura del disco**: FileVault su Mac, BitLocker su Windows; telefoni moderni già cifrati di default.
4. **Controlla le copie.** Dopo aver spostato i `.age` (Drive, chiavetta), lancia `stego verify` sulla copia: decifra e controlla ogni file per intero senza scrivere nulla. `ls` legge solo l'inizio dei file e non si accorge di un file troncato o danneggiato.
5. **Prima di cancellare**, stego verifica che il file cifrato su disco sia integro e che l'originale non sia cambiato durante la cifratura. In caso di dubbio l'originale **non** viene cancellato.
6. **Metadati visibili:** solo il numero dei file e la loro dimensione approssimativa. Per non rivelare la dimensione esatta, `lock` aggiunge un padding (schema Padmé): al massimo +12%, in media molto meno. Il padding sta dentro la parte cifrata, dopo l'archivio tar, e `tar -x` lo ignora.

## Recupero senza stego

Ogni `.age` è un file age standard che contiene un archivio tar con un solo file. Se un giorno stego non esistesse più:

```
age -d -i stego.key FILE.age | tar -x
```

`age` è disponibile ovunque: `brew install age`, `winget install FiloSottile.age`, `apt install age`, `pkg install age` (Termux). Serve **age 1.3.0 o successivo**, perché le versioni precedenti non conoscono le chiavi post-quantum: controlla con `age --version` (le distribuzioni Linux più vecchie possono avere una versione precedente).

Le vecchie chiavi X25519 (stego 0.1.0) servono solo per leggere i file già cifrati: `unlock` e `ls` le accettano ancora, `lock` le rifiuta. Per cifrare crea chiavi nuove con `stego keygen`.

## Prima prova consigliata

```
mkdir /tmp/prova && echo ciao > /tmp/prova/a.txt
stego lock /tmp/prova && ls /tmp/prova
stego unlock -rm /tmp/prova && cat /tmp/prova/a.txt
```
