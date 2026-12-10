#!/bin/sh
# =============================================================================
# ns_quickcheck.sh
# Copyright 2026 ceterion AG
# SPDX-License-Identifier: Apache-2.0
#
# Bereitgestellt "AS IS", ohne Gewaehrleistung oder Garantie irgendeiner Art, ausdruecklich oder
# stillschweigend, einschliesslich Marktgaengigkeit und Eignung fuer einen bestimmten Zweck. Nutzung
# auf eigene Verantwortung. Ein Verdict dieses Werkzeugs ersetzt keine forensische Untersuchung und
# keine Aussage des Herstellers. Haftung im gesetzlich zulaessigen Umfang ausgeschlossen.
# Siehe LICENSE und DISCLAIMER.md im Repository.
#
# Provided "AS IS", without warranty of any kind, express or implied, including merchantability and
# fitness for a particular purpose. Use at your own risk. A verdict of this tool does not replace a
# forensic investigation or a vendor statement. Liability excluded to the extent permitted by law.
# NetScaler ADC / Gateway - Sicherheits-Triage auf der Appliance: ein Lauf, ein Verdict. Entstanden fuer CTX697096,
# CTX697174 und CTX697191, gebaut fuer die Bulletins danach.
#
# Version : 18.28 (2026-12-10)
# Autor   : ceterion AG, Jens Miltenberger
# Plattform: NetScaler 13.1 / 14.1 (FreeBSD), /bin/sh. Offline auch Linux/macOS/WSL.
# Dateien : ns_quickcheck.conf (optional), ns_quickcheck.rules, ns_quickcheck.whitelist (optional)
#           ns_snapshot.conf wird fuer CLI_USER / CLI_SECRET_FILE / CLI_TIMEOUT mitgelesen.
#
# Bloecke
#   1 Build (gefixt / verwundbar / EoL / gestaged, Config gespeichert?)
#   2 Exposure (SAML, DTLS, Enhanced ISN, Partitions, Management auf SNIP)
#   3 Mitigation (Policies gebunden und wirksam, Hit-Counter, Deny-List)
#   4 Angriffsspuren der letzten N Stunden, Quell-IPs mit Zeitzonen-Abgleich, Download-Hosts
#   5 Kompromittierung (Payload-Pfade, Webshells, Persistenz, Listener, ausgehende Verbindungen,
#     ungespeicherte Config-Aenderungen, optional Vergleich gegen den letzten Snapshot)
#   6 Verdict: OK / INVESTIGATE / UPDATE / FORENSICS_FIRST mit Handlungstext, HA-Peer-Hinweis
#
# Aufruf
#   sh ns_quickcheck.sh                       online, Report als Datei plus anonymisierte Fassung, alles auf dem Bildschirm
#   sh ns_quickcheck.sh --brief               nur Befunde und Kurzzeilen auf dem Bildschirm (Report bleibt vollstaendig)
#   sh ns_quickcheck.sh --hours 24
#   sh ns_quickcheck.sh --compare latest      zusaetzlich gegen das juengste Snapshot-Set in out/
#   sh ns_quickcheck.sh --compare cron        gegen das juengste vollstaendige Set (status=complete)
#   sh ns_quickcheck.sh --testlog docs/testlogs/   Regel-Muster gegen Testlogs pruefen (Arbeitsplatz, nie Appliance)
#   sh ns_quickcheck.sh --compare /pfad       gegen ein entpacktes Archiv 1 (manifest/, state/)
#   sh ns_quickcheck.sh --anon /var/log/ns.log.1 > /var/tmp/ns.log.1.anon
#                                                 beliebigen Logauszug mit der Zuordnungstabelle dieser Appliance
#                                                 anonymisieren (Ausgabe auf stdout), fuer Issues und den Recherche-Prompt
#   sh ns_quickcheck.sh --anon=/var/tmp/auszug.txt    gleiche Option in der Schreibweise mit Gleichheitszeichen
#   sh ns_quickcheck.sh --html <report.txt>   vorhandenen Text-Report als HTML-Datei daneben schreiben (farbig, ohne Script);
#                                                 im Lauf: REPORT_HTML=1 in ns_quickcheck.conf
#   sh ns_quickcheck.sh --blocked /pfad/ns_quickcheck.blocked_ips   Sperrliste an anderem Ort (Vorgabe: neben dem Script)
#   sh ns_quickcheck.sh --anon /nsconfig/ns.conf > /var/tmp/ns.conf.anon   ns.conf fuer Support oder Issue: Geheimnisse werden ***
#   sh ns_quickcheck.sh --from /pfad          offline gegen entpackte Archive 1 (+3)
#   sh ns_quickcheck.sh --no-cli              CLI-Ebene aus
#   sh ns_quickcheck.sh --no-out              keine Reportdateien
#   sh ns_quickcheck.sh --out /pfad/datei     Reportdatei an anderem Ort (JSON daneben)
#   sh ns_quickcheck.sh --rules / --whitelist / --conf <datei>
#   sh ns_quickcheck.sh --ki-bundle           anonymisiertes Bundle (gekuerzte Regeln, Logzeilen) fuer den KI-Prompt
#   sh ns_quickcheck.sh --lang en             englische Ausgabe (Katalog ns_quickcheck.msg.en neben dem Script; Config LANG_QC)
#   sh ns_quickcheck.sh --pin <verzeichnis>   Pin-Zeilen fuer die Whitelist (Code-Dateien, --pin-all alle Dateien)
#
# Exit-Codes: 0 OK, 1 INVESTIGATE, 2 UPDATE/FORENSICS_FIRST, 3 Abbruch (Grund auf stderr), 4 ein anderer Lauf ist aktiv
# (Laufsperre ns_quickcheck.lock im Reportverzeichnis; kein Report, nichts veraendert).
#
# Reihenfolge der Konfiguration: Defaults, ns_snapshot.conf (nur CLI_*), ns_quickcheck.conf,
# Kommandozeile. Jede Datei nur, wenn root-owned und nicht group/world-writable.
#
# Verhalten: read-only, keine Named Pipes, Log- und Payload-Zeilen immer defanged.
# Exit-Codes: 0 OK, 1 INVESTIGATE, 2 UPDATE oder FORENSICS_FIRST, 3 Fehler
#
# Changelog: eine Zeile je Version; Details, Hashes und Teststatus in docs/releases/v<version>.md (ab 17.29)
#   18.28  2026-12-10 Stock-Stand "absent" und fehlende Stock-Datei gemeldet, runningConfig ohne Ausgabe als WARN, Vergleich: Weggefallen vor den Zeilen, Regelstand 2026-12-10b docs/releases/v18.28.md
#   18.27  2026-12-10 Regelstand 2026-12-10 (CTX697390: 11 CVEs je Train, Fix 14.1-73.64 / 13.1-64.43), Script sonst unveraendert docs/releases/v18.27.md
#   18.26  2026-12-02 Parser-Absturz der Appliance-Shell aus 18.25 behoben (Klammergruppe am Zeilenanfang vor einer Pipe) docs/releases/v18.26.md
#   18.25  2026-12-02 SERVICE_USERS, Simple ACLs als Regeln gezaehlt und am Sperr-Befund vermerkt (QUICKCHECK_BLOCK_ACL_PREFIX), Sperrdatum mit Uhrzeit, Hinweise je Gruppe, Vergleich nur bei gleichem Fenster docs/releases/v18.25.md
#   18.24  2026-12-01 zweite Sperrliste (QUICKCHECK_BLOCK_LIST), juengstes Sperrdatum gilt, RESULT mit version= und block_list=, Kontozahlen fuer alle AAA-Adressen, Spalten grund/konto_adressen/konten_norm docs/releases/v18.24.md
#   18.23  2026-12-01 HTML-Report im ceterion-Layout (Logo eingebettet, Palette, Kopf und Fuss) docs/releases/v18.23.md
#   18.22  2026-12-01 HTML-Report (REPORT_HTML=1, --html <datei>), Kategorie blocked_leak in den Adresslisten docs/releases/v18.22.md
#   18.21  2026-12-01 Sperre greift nicht als Rot ueber alle Quellen (Access-Log, AAA, SSH), Sperrliste ohne Datum als WARN und Gelb docs/releases/v18.21.md
#   18.20  2026-12-01 OWN_DOMAINS; Betreiber-Domains nur aus Config und OWN_DOMAINS, fremde Hostnamen aus Logzeilen als INFO und unmaskiert docs/releases/v18.20.md
#   18.19  2026-12-01 Anonymisierer: Betreiber-Domain als eigene Tabellenart, FQDN-foermige Objektnamen, ganzer Name unter der Domain, Konten in UPN-Form docs/releases/v18.19.md
#   18.18  2026-12-01 Injection-Quelle aus den Befundzeilen, wenn das Access-Log fehlt; Anonymisierer: FQDNs mit _ oder - statt Punkt und Namen unter der Betreiber-Domain docs/releases/v18.18.md
#   18.17  2026-12-01 Laufsperre (ein Lauf je Reportverzeichnis, Exit 4), Tagesarchive der Reportdateien (REPORT_ARCHIVE=day) docs/releases/v18.17.md
#   18.16  2026-11-30 Adresslisten mit Kontozahlen je AAA-Adresse (konten, konten_ok, fehl_ohne_konto; kumuliert konten_max) docs/releases/v18.16.md
#   18.15  2026-11-29 Regelstand 2026-11-29 (Quellkommentar RELEASED_14_1), Doku-Nachzug, Namens- und Changelog-Lints docs/releases/v18.15.md
#   18.14  2026-11-27 Regelstand 2026-11-27 (CVE-IDs CTX697305 korrigiert, CVE_ALIAS), kurze Hostnamen im Anonymisierer, Changelog als Einzeiler docs/releases/v18.14.md
#   18.13  2026-11-25 nscli meldet sich mit dem Service-Konto an (CLI_TARGET, whoami) statt per %% als interner Benutzer docs/releases/v18.13.md
#   18.12  2026-11-13 Loopback keine SSH-Brute-Force-Quelle, Core-Verzeichnisse nach Inhalt datiert, Verdict-Ziel aus RELEASED_* docs/releases/v18.12.md
#   18.11  2026-11-13 Ein JSON-Objekt je offener CVE, Boot-Toleranz fuer Core-Verzeichnisse, Regelstand 2026-11-13 (Review) docs/releases/v18.11.md
#   18.10  2026-11-13 Fensterfilter der Absturzpruefung auf FreeBSD (awk ohne {n}), Codes je CVE, RELEASED_<train>, Regelstand 2026-11-12b docs/releases/v18.10.md
#   18.9   2026-11-12 Regelstand 2026-11-12 (CTX697305, 28 CVEs), Fixtures auf 14.1-73.57, QC_NOW in der Dateiauswahl docs/releases/v18.9.md
#   18.8   2026-11-06 Absturz-Ereignisse vor dem Fensterbeginn verworfen, Reichweite des Logbestands aus erster lesbarer Zeile, QC_NOW docs/releases/v18.8.md
#   18.7   2026-11-06 Windows-Zeilenenden in Betreiberdateien beim Einlesen entfernt, Fehlermeldungen vor dem Katalog lesbar docs/releases/v18.7.md
#   18.6   2026-11-06 Profilmarken je Teilpruefung in Block 4, Anonymisierer tokenbasiert, Sequenz- und Laufzeit-Pruefungen docs/releases/v18.6.md
#   18.5   2026-11-05 Anonymisierer ein Muster je Klasse, ANON_ACCOUNTS=0, QC_PROFILE mit Start/Ende/Dauer, Config-Vorlage zweisprachig docs/releases/v18.5.md
#   18.4   2026-11-05 msg(): Endlosschleife bei Werten mit %<ziffer> behoben (Ersetzung von links nach rechts), Lint msg-percent docs/releases/v18.4.md
#   18.3   2026-11-05 Logcache (ns.log-Familie und messages einmal entpackt), CSP-Block in einem Durchlauf, QC_PROFILE docs/releases/v18.3.md
#   18.2   2026-11-05 CSP-Grundlast-INFO, CSP_SCAN_LEVEL, Firewall-Suche im CSP-Befund, Versionsregel mit eingefrorenen Notes docs/releases/v18.2.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-05 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.1   2026-11-04 AAA_OK_RE-Korrektur, Sammeladressen, Empfehlung je Adresse, nFactor, Kontendateien, Vergleich mit letztem Lauf, Shell-Block docs/releases/v18.1.md
#   18.0   2026-10-30 Nachrichtenkatalog msg.de/msg.en mit --lang, Finding-Codes im JSON, Vertrauensliste mit Ablaufdatum docs/releases/v18.0.md
#   17.44  2026-10-30 Vier Fehler aus der Katalog-Durchsicht: Sperrdatum in der Injection-Quellenliste doppelt docs/releases/v17.44.md
#   17.43  2026-10-28 Boot-Cores (INFO) zaehlen nicht mehr als Core-Beleg docs/releases/v17.43.md
#   17.42  2026-10-28 Cores: komprimierte Dateien (<proc>-<pid>.gz) werden dem Ereignis zugeordnet statt als docs/releases/v17.42.md
#   17.41  2026-10-28 Abstuerze, Linie "lieber mehr": jedes Ereignis mindestens Gelb docs/releases/v17.41.md
#   17.40  2026-10-28 Prozessabstuerze: Zeilen des Pitboss-Prozesses selbst ("proc <name> (<pid>) SIGNALED" / docs/releases/v17.40.md
#   17.39  2026-10-28 Prozessabstuerze: Restart-Zaehler je Ereignis (aus der folgenden "New pid"-Zeile) statt docs/releases/v17.39.md
#   17.38  2026-10-28 Verdict nennt die offenen CVEs und Bulletins mit Ziel-Build (bisher fest CTX697096 und docs/releases/v17.38.md
#   17.37  2026-10-28 CVE-Tabelle: Fix-Build "pending" = Hersteller hat noch keinen Fix-Build veroeffentlicht docs/releases/v17.37.md
#   17.36  2026-10-27 Zeitstempel je Web-Datei ueber perl statt awk-strftime (BWK-awk kennt strftime nicht, die docs/releases/v17.36.md
#   17.35  2026-10-27 --pin-all <pfad>: Pin-Zeilen fuer alle Dateien unter dem Pfad (nicht nur Code), fuer die docs/releases/v17.35.md
#   17.34  2026-10-27 Whitelist mit drei Regelformen: Verzeichnis (endet mit /; deckt nie Code ab), Datei docs/releases/v17.34.md
#   17.33  2026-10-27 Anonymisierer: Konten unter 3 Zeichen und reservierte Woerter (OK, INFO, WARN, GELB, ROT docs/releases/v17.33.md
#   17.32  2026-10-27 Anonymisierte Adresslisten (_ips_anon.tsv je Lauf, ns_quickcheck_observed_ips_anon.tsv docs/releases/v17.32.md
#   17.31  2026-10-27 Vertrauensliste ns_quickcheck.trusted_ips (adresse ; bis ; Bemerkung) oder --trusted docs/releases/v17.31.md
#   17.30  2026-10-23 CTX697263 (PHP2Shell, CVE-2026-109618/109619 im Management-Portal): vuln63 in RESULT docs/releases/v17.30.md
#   17.29  2026-10-21 AAA: Schlaefer (Fehlversuche an AAA_SLEEPER_DAYS Tagen im Fenster oder laut kumulierter docs/releases/v17.29.md
#   17.28  2026-10-21 Kumulierte Adressliste ohne Summe: anzahl_zuletzt, zuletzt_fenster_h, anzahl_max
#   17.27  2026-10-21 Kumulierte Adressliste zaehlt Tage statt Laeufe (ein Tag mit zehn Laeufen zaehlt einmal)
#   17.26  2026-10-21 Brute Force auf einzelne Konten als eigener Befund (AAA_BF_MIN Fehlversuche auf ein Konto
#   17.25  2026-10-21 Gateway-Anmeldefehler je Adresse mit Takt, Konten, Zeitraum und "Erfolg danach"
#   17.24  2026-10-21 Injection-Quelle bei Responder-Zeilen aus der Zeile selbst ("from IP", Client_ip
#   17.23  2026-10-21 Validierung (externes Review): Kernvariablen der Regeldatei zur Laufzeit geprueft (Exit 3)
#   17.22  2026-10-21 Quellen je /24 zusammengefasst (Sondierung, Dropper)
#   17.21  2026-10-21 Webserver-Fehlerlog in zwei Pruefungen: Interpreter-Fehler (HTTPERR_EXEC_RE, Rot
#   17.20  2026-10-21 "Log:" zaehlt je Datei die tatsaechlich gefundenen Zeilen (nicht die Rohmuster
#   17.19  2026-10-21 Zeile "Log:" je Befund (Datei und Trefferzahl)
#   17.18  2026-10-21 Adressen in den Befundbloecken ohne [.]-Maskierung (Betreiberwunsch
#   17.17  2026-10-21 Befundbloecke mit festen Beschriftungen (Wann, Ergebnis, Download-Host/Adresse, Quelle
#   17.16  2026-10-21 Sperrliste im Format "adresse ; seit ; Bemerkung" (Tabs weiter erlaubt)
#   17.15  2026-10-21 Sperrliste: Zeilen ab zwei Feldern gueltig (wo als Freitext, seit optional = nur
#   17.14  2026-10-21 Fix Anonymisierung: Hostname blieb in Dateinamen und zusammengesetzten Zeichenketten
#   17.13  2026-10-21 Sperrliste des Betreibers ns_quickcheck.blocked_ips (Adresse oder Netz, wo, seit, Ticket
#   17.12  2026-10-21 Anonymisierung fuer ns.conf: Geheimnisse hinter -encrypted und Secret-Parametern werden
#   17.11  2026-10-21 Detaillisten vollstaendig in Terminal und Report (DETAIL_MAX in der Config, Vorgabe 0 =
#   17.10  2026-10-21 Fix: BSD-sed kennt \t in der Ersetzung nicht
#   17.9   2026-10-21 Optionen mit Wert brechen ohne Wert mit Exit 3 ab (vorher stiller Normallauf)
#   17.8   2026-10-21 Custom-Datei darf CVE-Zeilen tragen (Block : <<'CVE' ... CVE, Format wie CVE_TABLE)
#   17.7   2026-10-20 Erklaertexte fuer Betreiber ohne Vorwissen: je Befund "Was passiert ist", "Zu tun"
#   17.6   2026-10-20 Adressliste je Lauf: ns_quickcheck_<host>_<zeit>_ips.tsv (kategorie, adresse, anzahl
#   17.5   2026-10-20 Verdict-Vokabular: OK, UPDATE (Build offen oder EoL), INVESTIGATE (Build gefixt, aber
#   17.4   2026-10-20 Fix: EOL_RELEASES wurde nie ausgewertet (EOL blieb 0)
#   17.3   2026-10-20 Fix: Arbeitsverzeichnis $BASE_DIR/tmp (Vorgabe, konfigurierbar WORK_BASE, Rueckfall
#   17.2   2026-10-20 Terminal zeigt alles, was in den Report geht (bisher --full)
#   17.1   2026-10-20 Anonymisierter Report je Lauf (ns_quickcheck_<ersatzhost>_<zeit>_anon.txt/.json
#   17.0   2026-10-20 Fix: SAML-abhaengige CVE (z
#   16.0   2026-10-19 Regeldatei Format 2: Indikatoren (ip, dom, hash, path) als Zeilen mit Herkunft (Quelle
#   15.1   2026-10-19 httpd.conf-mtime abseits der Boot-Zeit ist nur noch ROT, wenn der Inhalt einen Befund hat
#   15.0   2026-10-14 Fix: Ausgabefunktion bei Hash-Treffer (ok -> grn), seit 12.0, erst mit Stock-Hash auf
#   14.0   2026-10-14 SUSPECT_PROC_RE mit dreistufiger Parent-Bewertung (SUSPECT_PROC_PARENT_OK_RE = Info, cron
#   13.0   2026-10-14 Absturz der NetScaler-sh (SIGSEGV) in Block 5 behoben: Klammergruppe { if ...; }
#   12.0   2026-10-14 CISA-SIGMA-Stand (Regeldatei 2026-10-14): SUSPECT_PROC_RE prueft die Prozessliste mit
#   11.0   2026-10-13 --testlog <datei|verzeichnis>: prueft die Log-Muster der Regeldatei gegen Testlogs
#   10.0   2026-10-08 Befunde aus der ersten Kundenabnahme: Hex-Blobs (Passwort-Hashes) im Diff ns.conf.0
#   9.0    2026-10-08 Lizenz- und Urheberheader (Apache-2.0, ceterion AG, Jens Miltenberger), Disclaimer
#   8.0    2026-10-08 Alias-Pruefung: Ziel in Anfuehrungszeichen (Stock: Alias /logon/ "/var/netscaler/logon/")
#   7.0    2026-10-08 httpd.conf-Alias-Pruefung nach Ziel statt nach Pfad: ein Alias in Gateway-Pfade ist nur
#   6.0    2026-10-08 Fehlalarme aus dem ersten vollstaendigen Online-Lauf (Lab 14.1-73.41) beseitigt
#   5.0    2026-10-08 Fix Segfault von /bin/sh in Block 3 (bestand in V4 fort): Klammergruppen "$( { ...; } |
#   4.0    2026-10-08 Fix Segfault von /bin/sh im Online-Lauf mit Reportdatei (Block 3): Ausgabe ohne Perl-Pipe
#   3.0    2026-10-08 CVE-Tabelle in der Regeldatei (CVE_TABLE: Bulletin|CVE|Train|Fix|Bedingung|Text) ersetzt
#   2.0    2026-10-07 Config-Datei mit Schichtung ueber ns_snapshot.conf
#   1.0    2026-10-06 Erstfassung
# =============================================================================

PATH=/netscaler:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH
LC_ALL=C; export LC_ALL
umask 077
VERSION="18.28"; RULES_MIN="2026-10-23"   # aeltere Regeldateien laufen, aber Pruefungen ohne ihre Variablen entfallen
SELF="$0"; case "$SELF" in /*) ;; *) SELF="$(pwd)/$SELF" ;; esac
SELFDIR=$(cd "$(dirname "$SELF")" 2>/dev/null && pwd || dirname "$SELF")
BASE_DIR=/var/nssnapshot
WORK_BASE=""            # Arbeitsverzeichnis fuer Zwischendateien und --compare; leer = $BASE_DIR/tmp (Rueckfall /var/tmp)

# --- Defaults ------------------------------------------------------------------
HOURS=72
REPORT_DIR="$BASE_DIR/quickcheck"
REPORT_KEEP_DAYS=30
REPORT_ARCHIVE=""       # day = Reportdateien abgeschlossener Tage je Tag in ein tar.gz packen (18.17, fuer stuendliche Laeufe); leer = aus
REPORT_HTML=0           # 1 = je Lauf zusaetzlich einen HTML-Report schreiben (18.22): <report>.html und die anon-Fassung, farbig, Details aufklappbar
REPORT_UNPACKED_HOURS=48  # so lange bleiben Laeufe mindestens ungepackt (immer ganze Tage; der juengste Lauf und die kumulierten Listen bleiben stets offen)
LOCK_MAX_MIN=120        # Laufsperre: eine Sperre, die aelter ist, gilt als verwaist und wird uebernommen
QUICKCHECK_BLOCK_LIST="$BASE_DIR/ns_quickcheck_block.blocked_ips"   # Sperrliste des Sperr-Scripts netscaler-quickcheck-block (18.24), gleiches Format wie ns_quickcheck.blocked_ips; leer = nicht lesen
QUICKCHECK_BLOCK_ACL_PREFIX="qcb_"   # Namensanfang der Simple ACLs des Sperr-Scripts (18.25), nur fuer die Angabe der Herkunft; die Zuordnung Regel zu Adresse laeuft ueber srcIP; leer = keine Herkunftsangabe
SERVICE_USERS=""        # lokale System-User anderer Werkzeuge, durch Leerzeichen getrennt (18.25): kein Gelb "System-User neben nsroot", ihre Konto- und Bindungszeilen im Config-Diff sind INFO; CLI_USER gilt immer als Service-Konto
OWN_DOMAINS=""          # eigene registrierbare Domains des Betreibers, durch Leerzeichen getrennt, auch interne AD-Domains (18.20): alles darunter gilt als eigen und wird im anon-Report maskiert
LINE_MAX=400            # Zeichen je Logzeile in Terminal und Report; 0 = ungekuerzt
AAA_FAIL_IP=5           # Gateway-Anmeldefehler: ab so vielen Fehlversuchen von einer Adresse im Fenster Gelb
LOG_CACHE_MAX_MB=500    # ns.log-Familie und messages einmal entpackt im Arbeitsordner halten, wenn die Archive zusammen kleiner sind (Laufzeit)
ANON_ACCOUNTS=0         # 1 = anon-Fassungen von _accounts.tsv, _logons.tsv und observed_accounts.tsv im Lauf erzeugen (sonst bei Bedarf --anon <datei>)
QC_PROFILE=0            # 1 = Start, Ende, Dauer je Block nach stderr und als INFO in Block 6
CSP_SCAN_LEVEL=red      # Scanner-Payload im CSP-Report: red (Vorgabe) oder yellow fuer Betreiber mit regelmaessigem Schwachstellenscan
SHELL_CHECK=0           # 1 = Shell-Aktivitaet aus /var/log/bash.log auswerten (Block 4); Vorgabe aus, weil Systemscripte dort tausende Zeilen schreiben koennen
SHELL_CMD_MAX=50        # Befehlszeilen je Liste im Report (verdaechtige und alle)
SHELL_LOGIN_WIN=10      # Minuten: Shell-Sitzung ohne Anmeldung in auth.log in diesem Zeitraum davor ist Gelb (Shell ohne Login)
AAA_FACTOR_LOG=""       # eigene Logdatei fuer nFactor-Faktorzeilen (AAATM, Severity DEBUG), z. B. /var/log/aaa_debug.log; leer = ns.log
ACC_DAYS_MIN=3          # Gelb, wenn ein Konto kumuliert an so vielen Tagen Fehlversuche ohne jeden Erfolg hat (ns_quickcheck_observed_accounts.tsv)
AAA_OK_WIN_LATE=1440    # Minuten (24 h) nach dem letzten Fehlversuch, in denen ein spaeterer Erfolg desselben Kontos von derselben Adresse als "Nutzer, Erfolg spaeter" gilt (INFO)
AAA_OK_WIN=5            # Minuten nach dem letzten Fehlversuch, in denen ein Erfolg desselben Kontos von derselben Adresse als "Nutzer" gilt
AAA_SLEEPER_DAYS=2      # Schlaefer: Fehlversuche an so vielen verschiedenen Tagen, mehrere Konten, unter Maschinen-Takt
AAA_BF_MIN=20           # Brute Force: ab so vielen Fehlversuchen auf ein einzelnes Konto im Fenster (von beliebig vielen Adressen)
AAA_RATE=10             # Fehlversuche je Minute, ab denen eine Adresse als Maschine gilt
AAA_SHARED_OK=20        # Sammeladresse (Proxy, NAT, Carrier): ab so vielen erfolgreichen Anmeldungen einer Adresse im Fenster ...
AAA_SHARED_USERS=10     # ... und so vielen verschiedenen erfolgreichen Konten werden ihre Fehlversuche als INFO gefuehrt (aaa_shared)
AAA_FAIL_USERS=10       # ab so vielen verschiedenen Benutzernamen mit Fehlversuch von einer Adresse Gelb (Password Spraying)
CORE_BOOT_LEVEL=info    # leeres Core-Verzeichnis /var/core/<n> innerhalb 15 min nach Boot: info (Boot-Nachlauf) oder yellow (als Absturz-Ereignis)
LANG_QC=de              # Sprache von Report, Terminal und Adresslisten: de oder en (Katalog ns_quickcheck.msg.<sprache> neben dem Script)
TRUST_LEVEL=trust       # [TRUST] (Blau, ohne Verdict-Wirkung) oder yellow (als Gelb, mit Verdict-Wirkung)
FOOTER=1                # Fusszeile "Erstellt mit netscaler-quickcheck ..." im Report und in den anon-Fassungen; 0 = aus
PHP_ANOMALY_MIN=3       # PHP-Speicher-/Fatal-Muster im Management-Portal: ab so vielen Zeilen im Fenster wird gemeldet (CTX697263)
PROBE_LEVEL=yellow      # Webshell-Sondierungen: yellow (Vorgabe) oder info (nur Zaehlung, kein Einfluss auf das Verdict)
MGMT_NET_RE=""          # ERE fuer erlaubte Management-Adressen (z. B. "^10\.1\.|^192\.168\.10\."); leer = nur RFC 1918 gilt als intern
DETAIL_MAX=0            # Zeilen je Detailliste in Terminal und Report; 0 = alles (Vorgabe)
RULES_FILE=""
TESTLOG=""
WHITELIST_FILE=""; BLOCKED_FILE=""; TRUSTED_FILE=""; PIN_PATH=""; PIN_ALL=0; LANG_OPT=""
CLI_USER=""
CLI_SECRET_FILE="$BASE_DIR/ns_snapshot.secret"
CLI_TIMEOUT=20
CLI_TARGET=127.0.0.1    # Ziel der nscli-Anmeldung: 127.0.0.1 oder NSIP; mit "%%" liefe nscli als interner Benutzer ohne das Konto (18.13)
ACCESS_LOG_MAX_MB=200
# Notfall-msg() (18.7): vor dem Katalog-Laden den deutschen Katalog neben dem Script lesen, sonst Key plus Argumente
msg() { _ek="$1"; shift; _et=$(grep "^$_ek	" "$(dirname "$0")/ns_quickcheck.msg.de" 2>/dev/null | head -1 | cut -f2-)
  if [ -z "$_et" ]; then printf '%s' "$_ek"; for _a in "$@"; do printf ' %s' "$_a"; done; return; fi
  _ei=1; for _a in "$@"; do _et=$(printf '%s' "$_et" | awk -v p="%$_ei" -v v="$_a" 'BEGIN { ORS="" } { i=index($0, p); if (i) { print substr($0, 1, i-1) v substr($0, i+length(p)) } else print }'); _ei=$((_ei + 1)); done
  printf '%s' "$_et" | sed 's/%[1-9]//g'; }
CRLF_FIXED=""
# crlf_read <datei>: Inhalt ohne Wagenruecklauf (Windows-Zeilenenden in Betreiberdateien), merkt sich die Datei fuer den Kopf
crlf_has() { grep -q "$(printf '\r')" "$1" 2>/dev/null; }
CFG_NOTE_KEY=""
FROM=""; COMPARE=""; OUTFILE=""; NO_OUT=0; ANON_FILE=""; HTML_FILE=""; FULL=1; DO_CLI=1; CONF_FILE=""; KI_BUNDLE=0

# --- Config-Schichtung ---------------------------------------------------------
safe_file() { [ -f "$1" ] && perl -e '@s=stat($ARGV[0]) or exit 1; exit(($s[4]==0 && !($s[2] & 022)) ? 0 : 1)' "$1"; }
CFG_NOTE=""
SNAPCONF="$BASE_DIR/ns_snapshot.conf"
if safe_file "$SNAPCONF"; then
  _cu=$(sed -n 's/^CLI_USER=//p' "$SNAPCONF" | tail -1 | tr -d '"'"'"' ')
  _cs=$(sed -n 's/^CLI_SECRET_FILE=//p' "$SNAPCONF" | tail -1 | tr -d '"'"'"' ')
  _ct=$(sed -n 's/^CLI_TIMEOUT=//p' "$SNAPCONF" | tail -1 | tr -d '"'"'"' ')
  [ -n "$_cu" ] && { CLI_USER="$_cu"; CFG_NOTE_KEY=HDR_CFG_FROM_SNAPSHOT_CONF; }
  [ -n "$_cs" ] && CLI_SECRET_FILE="$_cs"
  [ -n "$_ct" ] && CLI_TIMEOUT="$_ct"
fi
# Erste Durchsicht der Argumente nur fuer --conf, damit die Datei vor den anderen Optionen geladen wird
_i=0; for _a in "$@"; do
  _i=$((_i + 1))
  case "$_a" in --conf) eval "CONF_FILE=\${$((_i + 1))}" ;; --conf=*) CONF_FILE="${_a#--conf=}" ;; esac
done
[ -n "$CONF_FILE" ] || CONF_FILE="$BASE_DIR/ns_quickcheck.conf"
if [ -f "$CONF_FILE" ]; then
  if safe_file "$CONF_FILE"; then
    _before="$CLI_USER"
    if crlf_has "$CONF_FILE"; then CRLF_FIXED="$CRLF_FIXED $(basename "$CONF_FILE")"; eval "$(tr -d '\r' < "$CONF_FILE")"
    else
      # shellcheck disable=SC1090
      . "$CONF_FILE"
    fi
    [ "$CLI_USER" != "$_before" ] && [ -n "$CLI_USER" ] && CFG_NOTE_KEY=HDR_CFG_FROM_QUICKCHECK_CONF
  else
    echo "$(msg ERR_CONF_IGNORED "$CONF_FILE")" >&2
  fi
fi

# --- Argumente (haben Vorrang) -------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --lang) [ $# -ge 2 ] && [ -n "$2" ] || { echo "ERROR: --lang braucht einen Wert: de oder en" >&2; exit 3; }; LANG_OPT="$2"; shift ;;
    --pin|--pin-all) [ $# -ge 2 ] && [ -n "$2" ] || { echo "$(msg ERR_PIN_NEEDS_PATH "$1" "$1")" >&2; exit 3; }; PIN_PATH="$2"; [ "$1" = "--pin-all" ] && PIN_ALL=1; shift ;;
    --hours|--from|--compare|--testlog|--rules|--whitelist|--blocked|--trusted|--conf|--out|--anon|--html)
      [ $# -ge 2 ] && [ -n "$2" ] || { echo "$(msg ERR_OPT_NEEDS_VALUE "$1" "$1" "$1")" >&2; exit 3; }
      case "$1" in
        --hours) HOURS="$2" ;; --from) FROM="$2" ;; --compare) COMPARE="$2" ;; --testlog) TESTLOG="$2" ;;
        --rules) RULES_FILE="$2" ;; --whitelist) WHITELIST_FILE="$2" ;; --blocked) BLOCKED_FILE="$2" ;; --trusted) TRUSTED_FILE="$2" ;; --conf) ;; --out) OUTFILE="$2" ;; --anon) ANON_FILE="$2" ;; --html) HTML_FILE="$2" ;;
      esac; shift ;;
    --hours=*)   HOURS="${1#--hours=}" ;;
    --from=*)    FROM="${1#--from=}" ;;
    --compare=*) COMPARE="${1#--compare=}" ;;
    --testlog=*) TESTLOG="${1#--testlog=}" ;;
    --rules=*)   RULES_FILE="${1#--rules=}" ;;
    --whitelist=*) WHITELIST_FILE="${1#--whitelist=}" ;;
    --blocked=*) BLOCKED_FILE="${1#--blocked=}" ;;
    --trusted=*) TRUSTED_FILE="${1#--trusted=}" ;;
    --conf=*)    ;;
    --out=*)     OUTFILE="${1#--out=}" ;;
    --no-out)    NO_OUT=1 ;;
    --anon=*)    ANON_FILE="${1#--anon=}" ;;
    --html=*)    HTML_FILE="${1#--html=}" ;;
    --full)      FULL=1 ;;
    --brief)     FULL=0 ;;
    --no-cli)    DO_CLI=0 ;;
    --ki-bundle) KI_BUNDLE=1 ;;
    --version)   echo "ns_quickcheck $VERSION"; exit 0 ;;
    -h|--help)   awk 'NR>2 && /^# =====/{exit} NR>2' "$SELF"; exit 0 ;;
    *) echo "$(msg ERR_OPT_UNKNOWN "$1")" >&2; exit 3 ;;
  esac
  shift
done
case "$HOURS" in ''|*[!0-9]*) echo "$(msg ERR_HOURS_NOT_NUMBER)" >&2; exit 3 ;; esac

# --- Regeln und Whitelist ------------------------------------------------------
[ -n "$RULES_FILE" ] || { RULES_FILE="$SELFDIR/ns_quickcheck.rules"; [ -f "$RULES_FILE" ] || RULES_FILE="$BASE_DIR/ns_quickcheck.rules"; }
[ -r "$RULES_FILE" ] || { echo "$(msg ERR_RULES_UNREADABLE "$RULES_FILE")" >&2; exit 3; }
if perl -e '@s=stat($ARGV[0]) or exit 1; exit(($s[2] & 022) ? 1 : 0)' "$RULES_FILE"; then
  # shellcheck disable=SC1090
  . "$RULES_FILE"
else echo "$(msg ERR_RULES_WRITABLE "$RULES_FILE")" >&2; exit 3; fi
# Format 2: IOC-Zeilen nach der Marke "# ===== IOC" (typ TAB wert TAB quelle TAB datum TAB klasse TAB fundstelle).
# Die Zeilen stehen in einem Here-Document (: <<'IOC' ... IOC), daher fuehrt das Sourcen sie nicht aus.
IOC_INACTIVE=0
if [ "${RULES_FORMAT:-1}" = "2" ]; then
  ioc_re()   { awk -F'\t' -v t="$1" 'f && $1==t && $6 !~ /PRUEFEN|ENTFERNEN/ { if (seen[$1 SUBSEP $2]++) next; v=$2; gsub(/\./, "\\.", v); if (t == "ip") v = "(^|[^0-9.])" v "([^0-9.]|$)"; if (t == "dom") v = "(^|[^A-Za-z0-9-])" v "([^A-Za-z0-9.-]|$)"; s = s (s ? "|" : "") v } /^: <<'"'"'IOC'"'"'$/ { f=1 } /^IOC$/ { f=0 } END { printf "%s", s }' "$RULES_FILE"; }
  ioc_list() { awk -F'\t' -v t="$1" 'f && $1==t && $6 !~ /PRUEFEN|ENTFERNEN/ { if (seen[$1 SUBSEP $2]++) next; s = s (s ? " " : "") $2 } /^: <<'"'"'IOC'"'"'$/ { f=1 } /^IOC$/ { f=0 } END { printf "%s", s }' "$RULES_FILE"; }
  ATTACKER_IP_RE=$(ioc_re ip); ATTACKER_DOM_RE=$(ioc_re dom)
  PAYLOAD_HASHES=$(ioc_list hash); PAYLOAD_PATHS=$(ioc_list path)
  IOC_INACTIVE=$(awk -F'\t' 'f && !/^#/ && NF>=6 && $6 ~ /PRUEFEN|ENTFERNEN/ { n++ } /^: <<'"'"'IOC'"'"'$/ { f=1 } /^IOC$/ { f=0 } END { print n+0 }' "$RULES_FILE")
  # Quelle eines Indikators fuer die Befundzeile: " - Quelle: <quelle> <datum>" (Format 2, Regeldatei dann Custom)
ioc_src_raw() { for f in "$RULES_FILE" "${RULES_FILE}.custom"; do [ -r "$f" ] || continue
    r=$(awk -F'\t' -v t="$1" -v w="$2" 'f && $1==t && $2==w { printf "%s %s", $3, $4; exit } /^: <<'"'"'IOC'"'"'$/ { f=1 } /^IOC$/ { f=0 }' "$f"); [ -n "$r" ] && { printf '%s' "$r"; return; }; done; }
ioc_src() { _r=$(ioc_src_raw "$1" "$2"); [ -n "$_r" ] && msg TRACE_IOC_SOURCE_FRAG "${_r%% *}" "${_r#* }"; }
# Custom-Datei des Betreibers neben der Regeldatei: gleicher Aufbau, additiv, nicht verteilt
  CUSTOM_FILE="${RULES_FILE}.custom"; CUSTOM_N=0
  if [ -r "$CUSTOM_FILE" ]; then
    if perl -e '@s=stat($ARGV[0]) or exit 1; exit(($s[2] & 022) ? 1 : 0)' "$CUSTOM_FILE"; then
      ioc_re_c()   { awk -F'\t' -v t="$1" 'f && $1==t && $6 !~ /PRUEFEN|ENTFERNEN/ { if (seen[$1 SUBSEP $2]++) next; v=$2; gsub(/\./, "\\.", v); if (t == "ip") v = "(^|[^0-9.])" v "([^0-9.]|$)"; if (t == "dom") v = "(^|[^A-Za-z0-9-])" v "([^A-Za-z0-9.-]|$)"; s = s (s ? "|" : "") v } /^: <<'"'"'IOC'"'"'$/ { f=1 } /^IOC$/ { f=0 } END { printf "%s", s }' "$CUSTOM_FILE"; }
      ioc_list_c() { awk -F'\t' -v t="$1" 'f && $1==t && $6 !~ /PRUEFEN|ENTFERNEN/ { if (seen[$1 SUBSEP $2]++) next; s = s (s ? " " : "") $2 } /^: <<'"'"'IOC'"'"'$/ { f=1 } /^IOC$/ { f=0 } END { printf "%s", s }' "$CUSTOM_FILE"; }
      C=$(ioc_re_c ip);   [ -n "$C" ] && ATTACKER_IP_RE="${ATTACKER_IP_RE:+$ATTACKER_IP_RE|}$C"
      C=$(ioc_re_c dom);  [ -n "$C" ] && ATTACKER_DOM_RE="${ATTACKER_DOM_RE:+$ATTACKER_DOM_RE|}$C"
      C=$(ioc_list_c hash); [ -n "$C" ] && PAYLOAD_HASHES="$PAYLOAD_HASHES $C"
      C=$(ioc_list_c path); [ -n "$C" ] && PAYLOAD_PATHS="$PAYLOAD_PATHS $C"
      CUSTOM_VERSION=$(grep -m1 '^CUSTOM_VERSION=' "$CUSTOM_FILE" | sed 's/^CUSTOM_VERSION="\(.*\)"$/\1/')
      CUSTOM_N=$(awk -F'\t' 'f && !/^#/ && NF>=6 && $6 !~ /PRUEFEN|ENTFERNEN/ { n++ } /^: <<'"'"'IOC'"'"'$/ { f=1 } /^IOC$/ { f=0 } END { print n+0 }' "$CUSTOM_FILE")
      # CVE-Zeilen der Custom-Datei: identische Zeilen (CTX, CVE, Train, Fix, Bedingung) nur einmal; abweichende zusaetzlich mit Kennung [custom]
      CVE_CUSTOM_N=0; CVE_CONFLICT_N=0; CVE_CONFLICTS=""
      _cc=$(awk '/^: <<'"'"'CVE'"'"'$/ { f=1; next } /^CVE$/ { f=0 } f && !/^#/ && NF { print }' "$CUSTOM_FILE")
      if [ -n "$_cc" ]; then
        _rules_rows=$(echo "$CVE_TABLE" | grep -v '^[[:space:]]*$' | grep -v '^#')
        _add=$(echo "$_cc" | awk -F'::' -v R="$_rules_rows" -v mf="$(msg_raw HDR_CVE_CONFLICT_FIX_FRAG)" -v mc="$(msg_raw HDR_CVE_CONFLICT_COND_FRAG)" 'function m(t,a,b,c,d) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); return t } BEGIN { n=split(R, a, "\n"); for (i=1;i<=n;i++) { split(a[i], f, "::"); same[f[1] "::" f[2] "::" f[3] "::" f[4] "::" f[5]]=1; key[f[1] "::" f[2] "::" f[3]]=f[4]; cond[f[1] "::" f[2] "::" f[3]]=f[5] } }
          { k5=$1 "::" $2 "::" $3 "::" $4 "::" $5; k3=$1 "::" $2 "::" $3; c++
            if (k5 in same) { d++; next }
            if (k3 in key) { conf++; if (key[k3] != $4) conflicts = conflicts m(mf, $2, $3, key[k3], $4) " "; else conflicts = conflicts m(mc, $2, $3, cond[k3], $5) " " }
            print $1 "::" $2 "::" $3 "::" $4 "::" $5 "::" $6 " [custom]" }
          END { printf "%d %d %d\n", c+0, d+0, conf+0 > "/dev/stderr"; print "CONFLICTS\t" conflicts > "/dev/stderr" }' 2>"$WORK/cvec.err")
        read -r CVE_CUSTOM_N _dup CVE_CONFLICT_N < "$WORK/cvec.err"
        CVE_CONFLICTS=$(awk -F'\t' '$1=="CONFLICTS" { print $2 }' "$WORK/cvec.err")
        [ -n "$_add" ] && CVE_TABLE=$(printf '%s\n%s\n' "$CVE_TABLE" "$_add")
      fi
    else echo "$(msg ERR_CUSTOM_WRITABLE "$CUSTOM_FILE")" >&2; fi
  fi
fi
for _v in RULES_VERSION TRIGGER_RE OBFUSC_RE CMD_NAMES LOGON_HINT_RE ADMIN_CMD_RE CVE_TABLE; do eval "_x=\${$_v:-}"; [ -n "$_x" ] || { echo "$(msg ERR_RULES_CORE_VAR_MISSING "$_v" "$RULES_FILE")" >&2; exit 3; }; done
: "${RULES_VERSION:=?}"; : "${SUSPECT_PROC_RE:=}"; : "${SUSPECT_PROC_PARENT_OK_RE:=}"; : "${SUSPECT_PROC_CHILD_RE:=}"; : "${DROPPER_PATH_RE:=}"; : "${STOCK_FILE_HASHES:=}"; : "${STOCK_HASH_FILES:=}"; : "${ALLOWED_SYSTEM_USERS:=}"; : "${ATTACKER_IP_RE:=}"; : "${ATTACKER_DOM_RE:=}"; : "${CVE_TABLE:=}"; : "${KNOWN_LISTENER_RE:=}"; : "${STOCK_ALIAS_ROOTS:=/netscaler/ /var/ns_gui/ /var/netscaler/ /var/vpn/ /var/python/ /var/nsinstall/}"
# Hashes von Script und Regeldatei fuer RESULT/JSON (FreeBSD sha256, sonst sha256sum)
sha256_of() { if command -v sha256 >/dev/null 2>&1; then sha256 -q "$1"; else sha256sum "$1" | cut -d' ' -f1; fi; }
SCRIPT_SHA=$(sha256_of "$SELF" 2>/dev/null); RULES_SHA=$(sha256_of "$RULES_FILE" 2>/dev/null)
CUSTOM_SHA=""; [ -r "${RULES_FILE}.custom" ] && CUSTOM_SHA=$(sha256_of "${RULES_FILE}.custom" 2>/dev/null)

# --- Testlog-Modus -------------------------------------------------------------
# Prueft die Log-Muster der Regeldatei gegen Testdateien. Nur Regex-Ebene plus die Injection-Pipeline
# aus Block 4 (ADMIN_CMD_RE-Ausschluss, LOGON_HINT_RE-Vorfilter). Keine Appliance, keine Whitelist.
if [ -n "$TESTLOG" ]; then
  : "${LOGON_HINT_RE:=}"; : "${TRIGGER_RE:=}"; : "${OBFUSC_RE:=}"; : "${CMD_NAMES:=}"; : "${LOGIN_PATH_RE:=}"
  : "${NSAAAD_CRASH_RE:=}"; : "${NSAAAD_CRASH_LEGACY_RE:=}"; : "${PITBOSS_RE:=}"; : "${KERNEL_EXIT_RE:=}"; : "${AAA_FACTOR_OK_RE:=}"; : "${AAA_FACTOR_FAIL_RE:=}"; : "${SHELL_LOG_RE:=}"; : "${SHELL_SUSPECT_RE:=}"; : "${SHELL_OWN_RE:=}"; : "${CSP_REPORT_RE:=}"; : "${CSP_REPORT_PATH_RE:=}"; : "${HTTPERR_CRASH_RE:=}"; : "${KERNEL_MEM_RE:=}"; : "${KERNEL_PANIC_RE:=}"; : "${DTLS_FAIL_RE:=}"; : "${PPE_CRASH_RE:=}"; : "${ADMIN_CMD_RE:=}"; : "${DROPPER_PATH_RE:=}"; : "${SUSPECT_PROC_RE:=}"; : "${HTTPERR_EXEC_RE:=}"; : "${HTTPERR_PROBE_RE:=}"; : "${AUTH_LOGIN_RE:=}"; : "${AUTH_FAIL_RE:=}"; : "${MGMT_PATH_RE:=}"; : "${AAA_FAIL_RE:=}"; : "${AAA_OK_RE:=}"; : "${HTTPERR_PHP_ANOMALY_RE:=}"
  CMDRE="[;|&\`]([[:space:]]|%20)*($CMD_NAMES)([[:space:]<>;|&\`\$]|%20|%3B|\\\$|$)|(%3B|%7C|%26)($CMD_NAMES)(%20|%24|%3B|%7C|$)"
  CHECKS="INJECTION TRIGGER_RE OBFUSC_RE CMD LOGIN_PATH_RE ATTACKER_IP_RE ATTACKER_DOM_RE NSAAAD_CRASH_RE NSAAAD_CRASH_LEGACY_RE PITBOSS_RE KERNEL_EXIT_RE HTTPERR_CRASH_RE KERNEL_MEM_RE KERNEL_PANIC_RE DTLS_FAIL_RE PPE_CRASH_RE DROPPER_PATH_RE SUSPECT_PROC_RE HTTPERR_EXEC_RE HTTPERR_PROBE_RE AUTH_LOGIN_RE AUTH_FAIL_RE MGMT_PATH_RE AAA_FAIL_RE AAA_OK_RE AAA_FACTOR_OK_RE AAA_FACTOR_FAIL_RE SHELL_LOG_RE SHELL_SUSPECT_RE HTTPERR_PHP_ANOMALY_RE"
  tl_count() { # $1 datei $2 pruefung
    case "$2" in
      INJECTION) grep -avE "$ADMIN_CMD_RE" "$1" | grep -aiE "$LOGON_HINT_RE" | grep -acE "$TRIGGER_RE|$OBFUSC_RE|$CMDRE" ;;
      CMD)       grep -acE "$CMDRE" "$1" ;;
      ATTACKER_DOM_RE) eval "_re=\$$2"; if [ -n "$_re" ]; then grep -aciE "$_re" "$1"; else echo 0; fi ;;
      *)         eval "_re=\$$2"; if [ -n "$_re" ]; then grep -acE "$_re" "$1"; else echo 0; fi ;;
    esac
  }
  if [ -d "$TESTLOG" ]; then TLDIR="$TESTLOG"; TLFILES=$(ls "$TESTLOG"/*.log 2>/dev/null); else TLDIR=$(dirname "$TESTLOG"); TLFILES="$TESTLOG"; fi
  EXP="$TLDIR/expected.txt"
  [ -n "$TLFILES" ] || { echo "$(msg ERR_TESTLOG_NO_LOGS "$TESTLOG")" >&2; exit 3; }
  echo "$(msg TLOG_HEAD "$VERSION" "$RULES_VERSION" "$( [ -f "$EXP" ] && echo "$EXP" || echo $(msg TLOG_EXPECT_NONE) )")"
  NPASS=0; NFAIL=0
  for f in $TLFILES; do
    b=$(basename "$f"); echo "== $b"
    for c in $CHECKS; do
      n=$(tl_count "$f" "$c"); n=${n:-0}
      want=""
      if [ -f "$EXP" ]; then
        want=$(grep -E "^$b:($c|\*):" "$EXP" | grep -vE '^#' | tail -1 | cut -d: -f3)
      fi
      if [ -z "$want" ]; then printf '%s\n' "$(msg TLOG_ROW_NO_EXPECT "$(printf '%-16s' "$c")" "$(printf '%4s' "$n")")"; continue; fi
      if [ "$want" -eq 0 ]; then
        if [ "$n" -eq 0 ]; then st=PASS; NPASS=$((NPASS+1)); else st=FAIL; NFAIL=$((NFAIL+1)); fi
        printf '%s\n' "$(msg TLOG_ROW_EXPECT_ZERO "$(printf '%-16s' "$c")" "$(printf '%4s' "$n")" "$st")"
      else
        if [ "$n" -ge "$want" ]; then st=PASS; NPASS=$((NPASS+1)); else st=FAIL; NFAIL=$((NFAIL+1)); fi
        printf '%s\n' "$(msg TLOG_ROW_EXPECT_MIN "$(printf '%-16s' "$c")" "$(printf '%4s' "$n")" "$(printf '%-5s' "$want")" "$st")"
      fi
    done
    na=$(grep -acE "$ADMIN_CMD_RE" "$f"); printf '%s\n' "$(msg TLOG_ROW_ADMIN "$(printf '%-16s' ADMIN)" "$(printf '%4s' "$na")")"
  done
  # Erwartungen, deren Datei oder Pruefung es nicht gibt
  if [ -f "$EXP" ]; then
    grep -vE '^#|^[[:space:]]*$' "$EXP" | while IFS=: read -r ef ec ew; do
      [ -f "$TLDIR/$ef" ] || { echo "$(msg TLOG_FAIL_MISSING_FILE "$ef")"; }
      case " $CHECKS * " in *" $ec "*) ;; *) echo "$(msg TLOG_FAIL_UNKNOWN_CHECK "$ec")" ;; esac
    done | tee "$TLDIR/.exp_err.$$" ; NFAIL=$((NFAIL + $(grep -c . "$TLDIR/.exp_err.$$"))); rm -f "$TLDIR/.exp_err.$$"
  fi
  echo "$(msg TLOG_SUMMARY "$NPASS" "$NFAIL")"
  [ "$NFAIL" -eq 0 ] && exit 0 || exit 1
fi
[ -n "$WHITELIST_FILE" ] || WHITELIST_FILE="$SELFDIR/ns_quickcheck.whitelist"
WL_OK=0; [ -f "$WHITELIST_FILE" ] && { safe_file "$WHITELIST_FILE" && WL_OK=1 || echo "$(msg ERR_WHITELIST_IGNORED "$WHITELIST_FILE")" >&2; }
# wl <typ>: Regex-Alternation aller Whitelist-Regeln dieses Typs, leer wenn keine
wl() { [ "$WL_OK" -eq 1 ] || return 0; grep -E "^$1:" "$WHITELIST_FILE" 2>/dev/null | sed "s/^$1://" | grep -v '^[[:space:]]*$' | tr '\n' '|' | sed 's/|$//'; }
WL_USER=$(wl user); WL_LISTENER=$(wl listener); WL_PATH=$(wl path); WL_CRON=$(wl cron); WL_MITIG=$(wl mitigation)
# webfile-Regeln: optionaler Hash-Pin "webfile:<regex>@sha256=<hash>"; ohne Pin wie bisher, mit Pin nur bei gleichem Hash
WL_WEBFILE=$(wl webfile | tr '|' '\n' | sed 's/@sha256=[0-9a-f]*$//' | tr '\n' '|' | sed 's/|$//')
WL_WEBPIN="$WORK/wl_webpin.tsv"; : > "$WL_WEBPIN"
[ "$WL_OK" -eq 1 ] && grep -E '^webfile:.*@sha256=[0-9a-f][0-9a-f]*$' "$WHITELIST_FILE" 2>/dev/null | sed 's/^webfile://' | awk -F'@sha256=' 'length($2)==64 { printf "%s\t%s\n", $1, $2 }' > "$WL_WEBPIN"
# filter_wl <regex>: Zeilen entfernen, die auf die Whitelist passen (leerer Regex = nichts filtern)
filter_wl() { if [ -n "$1" ]; then grep -vE "$1"; else cat; fi; }

# --- Modus und Pfade -----------------------------------------------------------
if [ -n "$FROM" ]; then
  MODE=offline; ROOT="${FROM%/}"
  [ -d "$ROOT" ] || { echo "$(msg ERR_FROM_DIR_MISSING "$ROOT")" >&2; exit 3; }
  NSCONF="$ROOT/flash/nsconfig/ns.conf"; [ -f "$NSCONF" ] || NSCONF="$ROOT/nsconfig/ns.conf"
  STATE="$ROOT/state"; META="$ROOT/manifest/meta.tsv"; MANIFEST="$ROOT/manifest/files.tsv"
  DO_CLI=0
elif [ -n "$HTML_FILE" ]; then
  MODE=offline; ROOT=""; NSCONF=/dev/null; STATE=""; META=""; MANIFEST=""; DO_CLI=0   # --html <datei>: reine Umwandlung, ohne Appliance und ohne root
else
  [ -d /netscaler ] || { echo "$(msg ERR_NOT_NETSCALER)" >&2; exit 3; }
  [ "$(id -u)" -eq 0 ] || { echo "$(msg ERR_NOT_ROOT)" >&2; exit 3; }
  MODE=online; ROOT=""
  NSCONF=/nsconfig/ns.conf; STATE=""; META=""; MANIFEST=""
fi
[ -r "$NSCONF" ] || { echo "$(msg ERR_NSCONF_UNREADABLE "$NSCONF")" >&2; exit 3; }
LOGDIR="$ROOT/var/log"
ETC_HTTPD="$ROOT/etc/httpd.conf"; [ -f "$ETC_HTTPD" ] || ETC_HTTPD="$ROOT/flash/nsconfig/httpd.conf"
HOST=$(hostname 2>/dev/null | cut -d. -f1)
[ "$MODE" = offline ] && [ -f "$META" ] && HOST=$(awk -F'\t' '$1=="hostname"{print $2}' "$META")
[ -n "$HOST" ] || HOST=netscaler
TS=$(date +%Y%m%d_%H%M%S); NOW=$(date +%s)
# QC_NOW (nur offline, Testhaken 18.8): fester Bezugszeitpunkt (Epoche), damit Fixtures mit Fenstergrenzen stabile Referenzen liefern
[ "$MODE" = offline ] && case "${QC_NOW:-}" in *[!0-9]*|"") ;; *) NOW=$QC_NOW ;; esac
# Arbeitsverzeichnis: /var/tmp (auf NetScaler das grosse Dateisystem), nicht /tmp auf dem kleinen Root-Dateisystem
WTMP="${WORK_BASE:-${TMPDIR:-}}"
if [ -z "$WTMP" ]; then
  if [ "$MODE" = online ] && [ -d "$BASE_DIR" ]; then WTMP="$BASE_DIR/tmp"; mkdir -p "$WTMP" 2>/dev/null; chmod 700 "$WTMP" 2>/dev/null; fi
  [ -n "$WTMP" ] && [ -w "$WTMP" ] || { [ -d /var/tmp ] && [ -w /var/tmp ] && WTMP=/var/tmp || WTMP=/tmp; }
fi
# Reste abgebrochener Laeufe im eigenen Arbeitsverzeichnis entfernen (aelter als ein Tag)
case "$WTMP" in "$BASE_DIR"/tmp) find "$WTMP" -maxdepth 1 -type d -name 'qc.*' -mtime +1 -exec rm -rf {} + 2>/dev/null ;; esac
WORK=$(mktemp -d "$WTMP/qc.XXXXXX" 2>/dev/null) || { WORK="$WTMP/qc.$$"; mkdir -p "$WORK"; }
# crlf_clean VAR: Betreiberdatei mit Windows-Zeilenenden als bereinigte Kopie im Arbeitsordner lesen (18.7)
crlf_clean() { eval "_cf=\${$1:-}"; [ -n "$_cf" ] && [ -f "$_cf" ] || return 0; crlf_has "$_cf" || return 0
  _cc="$WORK/crlf_$(basename "$_cf")"; tr -d '\r' < "$_cf" > "$_cc"; chmod 600 "$_cc"; eval "$1=\"\$_cc\""; CRLF_FIXED="$CRLF_FIXED $(basename "$_cf")"; }
crlf_clean WHITELIST_FILE; crlf_clean CUSTOM_FILE

# --- Nachrichtenkatalog (18.0): KEY<TAB>Text, Platzhalter %1..%9; de ist Pflicht, andere Sprachen fallen je Key auf de zurueck ---
MSG_LANG="${LANG_OPT:-${LANG_QC:-de}}"; case "$MSG_LANG" in de|en) ;; *) echo "ERROR: --lang: nur de oder en" >&2; exit 3 ;; esac
MSG_DE="$SELFDIR/ns_quickcheck.msg.de"; [ -f "$MSG_DE" ] || MSG_DE="$BASE_DIR/ns_quickcheck.msg.de"
MSG_FILE="$SELFDIR/ns_quickcheck.msg.$MSG_LANG"; [ -f "$MSG_FILE" ] || MSG_FILE="$BASE_DIR/ns_quickcheck.msg.$MSG_LANG"
[ -r "$MSG_DE" ] || { echo "ERROR: Nachrichtenkatalog nicht lesbar: $MSG_DE (gehoert neben das Script)" >&2; exit 3; }
msg_load() { awk -F'\t' '/^#/ || NF < 2 { next } { k=$1; t=$2; gsub(/'"'"'/, "'"'"'\\'"'"''"'"'", t); printf "MSG_%s='"'"'%s'"'"'\n", k, t }' "$1"; }
msg_load "$MSG_DE" > "$WORK/msg.sh"; MSG_MISSING=0
if [ "$MSG_LANG" != de ]; then
  if [ -r "$MSG_FILE" ]; then msg_load "$MSG_FILE" >> "$WORK/msg.sh"; grep -v '^#' "$MSG_DE" | cut -f1 | sort -u > "$WORK/msg_de.keys"; grep -v '^#' "$MSG_FILE" | cut -f1 | sort -u > "$WORK/msg_xx.keys"; MSG_MISSING=$(awk 'NR==FNR { k[$0]=1; next } !($0 in k)' "$WORK/msg_xx.keys" "$WORK/msg_de.keys" | grep -c .)
  else echo "WARN: Nachrichtenkatalog $MSG_FILE fehlt, Ausgabe auf Deutsch" >&2; MSG_LANG=de; fi
fi
. "$WORK/msg.sh"
MSG_SHA256=$(sha256 -q "$MSG_FILE" 2>/dev/null || sha256sum "$MSG_FILE" 2>/dev/null | cut -c1-64)
# msg KEY [wert1 ... wert9]: Text des Katalogs mit eingesetzten Platzhaltern; unbekannter Key wird als [KEY] gezeigt
msg() {
  _mk="$1"; shift; case "$_mk" in TAG_*) ;; *_RED|*_YEL|*_ORG|*_TRU) printf '%s' "$_mk" > "$WORK/msg.last" 2>/dev/null ;; esac; eval "_mt=\"\${MSG_$_mk:-}\""; [ -n "$_mt" ] || { printf '%s' "[$_mk]"; return; }
  # Platzhalter ohne Muster in Anfuehrungszeichen (FreeBSD-sh-Parser): %n ist kein Glob-Zeichen, daher unquoted sicher
  # Ein Durchlauf von links nach rechts: jeweils den fruehesten Platzhalter %1..%9 suchen, Wert einsetzen, dahinter weitermachen.
  # Eingesetzte Werte werden nie erneut durchsucht (Endlosschleife bei %2527 im Wert); Platzhalter ohne Argument entfallen.
  _mo=""; _mr="$_mt"
  while :; do
    case "$_mr" in *%[1-9]*) ;; *) break ;; esac
    _bd=""; _bl=${#_mr}
    for _d in 1 2 3 4 5 6 7 8 9; do case "$_mr" in *%$_d*) _px="${_mr%%%$_d*}"; [ ${#_px} -lt "$_bl" ] && { _bl=${#_px}; _bd=$_d; } ;; esac; done
    _px="${_mr%%%$_bd*}"; eval "_mv=\${$_bd:-}"
    _mo="$_mo$_px$_mv"; _mr="${_mr#*%$_bd}"
  done
  _mt="$_mo$_mr"
  printf '%s' "$_mt"
}
# msg_raw KEY: Vorlage unveraendert (mit %n), fuer awk/perl, die selbst einsetzen
msg_raw() { eval "printf '%s' \"\${MSG_$1:-}\""; }
[ -n "$CFG_NOTE_KEY" ] && CFG_NOTE="$(msg "$CFG_NOTE_KEY")"
# Kennung als Spaltenfeld: auf 8 Zeichen aufgefuellt, ab 8 Zeichen ein Leerzeichen dahinter (entspricht der Ausgabe bis 17.44)
tagf() { _t=$(msg "$1"); _l=${#_t}; if [ "$_l" -ge 8 ]; then printf '  %s ' "$_t"; else printf '  %-8s' "$_t"; fi; }

# --- HTML-Report (18.22): der fertige Text-Report als eine in sich geschlossene HTML-Datei, Zeile fuer Zeile umgesetzt ---
# Der Report enthaelt Text von Absendern (Logzeilen, Payloads, Kontonamen). Deshalb: jedes Zeichen aus dem Report wird
# maskiert, die Datei enthaelt kein Script und keinen Link aus Reportwerten, und eine Content-Security-Policy verbietet
# Scripts und jedes Nachladen. Einklappen laeuft ueber <details>. Kennungen beider Kataloge werden erkannt.
# Layout seit 18.23 nach der ceterion-Palette (Navy 213258, Rot D0103A nur als Akzent, neutrale Flaechen E8EBF3); die Befundfarben
# bleiben, weil sie Bedeutung tragen. Das Logo ist als SVG eingebettet (Marke der ceterion AG, nicht Teil der Apache-Lizenz);
# sein kleines eingebettetes Bild braucht img-src data:, geladen wird weiterhin nichts. Einziger Link: die feste Projektadresse im Fuss.
html_report() {
  T_OK="$(msg_raw TAG_OK)" T_INFO="$(msg_raw TAG_INFO)" T_WARN="$(msg_raw TAG_WARN)" T_YEL="$(msg_raw TAG_YELLOW)" T_RED="$(msg_raw TAG_RED)" T_ORG="$(msg_raw TAG_ORANGE)" T_TRU="$(msg_raw TAG_TRUST)" \
  T_ACT="$(msg_raw TAG_ACTION)" T_RES="$(msg_raw TAG_RESULT)" L_OVER="$(msg_raw HTML_OVERVIEW_HEAD)" L_NONE="$(msg_raw HTML_NO_FINDINGS)" L_DET="$(msg_raw HTML_DETAILS_FRAG)" \
  L_NOTE="$(msg_raw HTML_SOURCE_NOTE)" L_ADDR="$(msg_raw HTML_ADDR_ROWS_FRAG)" L_REP="$(msg_raw HTML_REPORT_HEAD)" HL="${MSG_LANG:-de}" SRCNAME="$(basename "$1")" perl -e '
    my %cls=("[OK]"=>"ok","[INFO]"=>"info","[WARN]"=>"warn","[GELB]"=>"yel","[YELLOW]"=>"yel","[ROT]"=>"red","[RED]"=>"red","[ORANGE]"=>"org","[TRUST]"=>"tru");
    $cls{$ENV{T_OK}}="ok"; $cls{$ENV{T_INFO}}="info"; $cls{$ENV{T_WARN}}="warn"; $cls{$ENV{T_YEL}}="yel"; $cls{$ENV{T_RED}}="red"; $cls{$ENV{T_ORG}}="org"; $cls{$ENV{T_TRU}}="tru";
    my $act=$ENV{T_ACT} || "ACTION"; my $res=$ENV{T_RES} || "RESULT";
    sub e { my $s=shift; $s="" unless defined $s; $s =~ s/[^\t\x20-\x7e\x80-\xff]/./g; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s =~ s/\x27/&#39;/g; return $s }
    sub lbl { my ($t,$v)=@_; my $i=index($t,"%1"); return $i < 0 ? e($t) : e(substr($t,0,$i)).e($v).e(substr($t,$i+2)) }
    open(my $in, "<", $ARGV[0]) or exit 1; my @L=<$in>; close $in; chomp @L; s/\r$// for @L;
    my (@n,$cur,$head,%kv,$action);
    for my $l (@L) {
      if ($l =~ /^          \| ?(.*)$/) { if ($cur) { push @{$cur->{d}}, $1 } else { $cur={t=>"pre",d=>[$1]}; push @n,$cur } next }
      $cur=undef;
      if ($l =~ /^\s*$/) { next }
      if ($l =~ /^== (.*) ==$/) { push @n,{t=>"h",x=>$1}; next }
      if ($l =~ /^  (\[[A-Z]+\])\s+(.*)$/ && $cls{$1}) { $cur={t=>"f",c=>$cls{$1},tag=>$1,x=>$2,d=>[]}; push @n,$cur; next }
      if ($l =~ /^\Q$act\E: (\S+)/) { $action=$1; push @n,{t=>"act",x=>$l,a=>$1}; next }
      if ($l =~ /^\Q$res\E /) { for my $p (split / /, $l) { $kv{$1}=$2 if $p =~ /^([^=]+)=(.*)$/ } push @n,{t=>"res",x=>$l}; next }
      if ($l =~ /^  (\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(.*)$/) { if (@n && $n[-1]{t} eq "tab") { push @{$n[-1]{r}}, [$1,$2,$3] } else { push @n,{t=>"tab",r=>[[$1,$2,$3]]} } next }
      if (!defined $head && $l =~ /^ns_quickcheck \S+ +host=/) { $head=$l; next }
      push @n,{t=>"p",x=>$l} }
    $action=$kv{action} unless defined $action; $action="" unless defined $action;
    my %ac=(FORENSICS_FIRST=>"red",UPDATE=>"red",INVESTIGATE=>"yel",OK=>"ok"); my $acl=$ac{$action} || "info";
    my ($nr,$ny,$no)=(0,0,0); my $id=0; my @ov;
    for my $x (@n) { next unless $x->{t} eq "f"; $nr++ if $x->{c} eq "red"; $ny++ if $x->{c} eq "yel"; $no++ if $x->{c} eq "org";
      if ($x->{c} eq "red" || $x->{c} eq "yel") { $x->{id}="f".(++$id); push @ov,$x } }
    my $host=defined $kv{host} ? $kv{host} : ""; ($host)=($head =~ /host=(\S+)/) if $host eq "" && defined $head; $host="" unless defined $host;
    my $css=q~:root{--bg:#fff;--fg:#2f2f30;--mut:#747678;--line:#cad2e3;--card:#e8ebf3;--navy:#213258;--acc:#d0103a;--hd:#213258;--red:#b3261e;--redb:#fdecea;--yel:#8a5a00;--yelb:#fff4d6;--org:#b4500a;--orgb:#ffeeda;--ok:#1b6e3c;--okb:#e7f5ec;--info:#3d5a80;--infob:#eef2f7;--warn:#7a4b00;--warnb:#fff0cc;--tru:#5b3a8c;--trub:#f1eaf9}
@media (prefers-color-scheme:dark){:root{--bg:#12151c;--fg:#e4e7eb;--mut:#9aa4b1;--line:#2b3550;--card:#1a2030;--hd:#cad2e3;--red:#ff8a80;--redb:#3a1c1a;--yel:#ffd166;--yelb:#3a3016;--org:#ffb070;--orgb:#3a2714;--ok:#7bd69a;--okb:#16301f;--info:#9db8dc;--infob:#1c2530;--warn:#ffcf70;--warnb:#3a3016;--tru:#c9a8f5;--trub:#2a2038}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:18px 20px 40px}h2{font-size:16px;margin:26px 0 8px;padding-bottom:4px;color:var(--hd);border-bottom:2px solid var(--line)}
.top{display:flex;align-items:center;gap:18px;background:#fff;border-radius:8px 8px 0 0;padding:10px 16px;border-bottom:3px solid var(--navy);position:relative;margin-bottom:12px}
.top:after{content:"";position:absolute;left:0;bottom:-3px;width:128px;height:3px;background:var(--acc)}.top .lg{flex:0 0 auto;display:block}
.top h1{font-size:19px;margin:0;color:var(--navy);font-weight:700}.top .hn{color:#747678;font-size:13px}
.foot{margin-top:26px;border-top:3px solid var(--navy);padding-top:8px;color:var(--mut);font-size:12px;position:relative}.foot:before{content:"";position:absolute;left:0;top:-3px;width:128px;height:3px;background:var(--acc)}.foot a{color:var(--hd)}
.mono,pre,.p,table{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}.hl{color:var(--mut);overflow-wrap:anywhere;margin-bottom:14px}
.tiles{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 16px}.tile{border:1px solid var(--line);border-radius:8px;padding:8px 14px;background:var(--card);min-width:96px}
.tile b{display:block;font-size:20px}.tile span{color:var(--mut);font-size:12px}
.f{display:flex;gap:10px;align-items:flex-start;border-left:4px solid var(--line);padding:5px 10px;margin:3px 0;border-radius:0 6px 6px 0;overflow-wrap:anywhere}
.tg{flex:0 0 auto;font:700 11px/1.6 ui-monospace,Menlo,Consolas,monospace;padding:0 7px;border-radius:10px;border:1px solid currentColor;min-width:62px;text-align:center}
.red{border-color:var(--red);background:var(--redb)}.red .tg,.tile.red b{color:var(--red)}.yel{border-color:var(--yel);background:var(--yelb)}.yel .tg,.tile.yel b{color:var(--yel)}
.org{border-color:var(--org);background:var(--orgb)}.org .tg,.tile.org b{color:var(--org)}.ok{border-color:var(--ok)}.ok .tg,.tile.ok b{color:var(--ok)}
.info{border-color:var(--info)}.info .tg{color:var(--info)}.warn{border-color:var(--warn);background:var(--warnb)}.warn .tg{color:var(--warn)}.tru{border-color:var(--tru);background:var(--trub)}.tru .tg{color:var(--tru)}
.red>.x,.yel>.x{font-weight:600}details{margin:0 0 6px 18px}summary{cursor:pointer;color:var(--mut);font-size:12px;padding:2px 0}
pre{margin:2px 0 8px;padding:8px 10px;background:var(--card);border:1px solid var(--line);border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere}
.p{white-space:pre-wrap;overflow-wrap:anywhere;margin:2px 0}.act{font-weight:700;font-size:15px;padding:8px 12px;margin:6px 0;border-radius:6px;border-left:6px solid}
ol.ov{margin:0 0 6px;padding-left:22px}ol.ov li{margin:3px 0}ol.ov a{color:inherit}ol.ov .tg{display:inline-block;margin-right:6px}
table{border-collapse:collapse;margin:4px 0 10px}td{padding:1px 14px 1px 0;vertical-align:top}tr:nth-child(even){background:var(--card)}
@media print{body{font-size:11px}.tile{background:none}details{margin-left:8px}}~;
    my $csp="default-src \x27none\x27; style-src \x27unsafe-inline\x27; img-src data:; base-uri \x27none\x27; form-action \x27none\x27";
    my $logo=q~<svg class="lg" role="img" aria-label="ceterion" width="96" height="40" viewBox="20 34 214 89" version="1.1" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" xml:space="preserve" xmlns:serif="http://www.serif.com/" style="fill-rule:evenodd;clip-rule:evenodd;stroke-linejoin:round;stroke-miterlimit:2;"><g id="Ebene-1" serif:id="Ebene 1"><path d="M183.465,62.599c-1.46,-12.154 -9.287,-22.365 -21.719,-22.365c-13.842,-0 -23.779,13.041 -23.779,13.041c0,-0 8.395,-10.212 20.338,-9.217c8.451,0.706 14.774,7.604 16.33,18.541l8.83,-0Z" style="fill:#fff;fill-rule:nonzero;"/><path d="M175.036,69.833c-0,23.625 -20.123,40.812 -30.303,40.081c-16.909,-1.216 -19.093,-18.471 -19.093,-18.471c-0,0 0.025,24.402 20.626,24.369c11.823,-0.02 33.714,-17.553 36.157,-45.971l-7.387,-0.008Z" style="fill:#fff;fill-rule:nonzero;"/><path d="M33.1,86.536c-5.178,-0 -7.094,-2.445 -7.094,-6.999l-0,-8.529c-0,-4.314 1.63,-6.997 7.094,-6.997l17.922,-0l-0,4.409l-17.012,-0c-1.821,-0 -2.588,0.672 -2.588,2.301l-0,9.106c-0,1.63 0.767,2.3 2.588,2.3l17.203,-0l-0,4.409l-18.113,-0Z" style="fill:#d0103a;fill-rule:nonzero;"/><path d="M58.925,77.717l0,2.109c0,1.631 0.768,2.301 2.588,2.301l18.211,-0l0,4.409l-19.362,-0c-5.081,-0 -6.519,-2.063 -6.519,-6.805l0,-8.914c0,-4.697 1.151,-6.806 6.519,-6.806l17.205,-0c5.367,-0 6.518,1.869 6.518,6.806l0,6.9l-25.16,-0Zm20.367,-7.477c0,-1.294 -0.385,-1.82 -1.63,-1.82l-17.108,-0c-1.246,-0 -1.629,0.526 -1.629,1.82l0,3.068l20.367,-0l0,-3.068Z" style="fill:#d0103a;fill-rule:nonzero;"/><path d="M93.664,86.536c-3.595,-0 -6.71,-1.439 -6.71,-7.045l0,-20.368l5.08,-0l0,4.888l8.53,-0l0,4.409l-8.53,-0l0,11.885c0,1.439 0.24,1.822 2.254,1.822l6.901,-0l0,4.409l-7.525,-0Z" style="fill:#d0103a;fill-rule:nonzero;"/><path d="M109.045,77.717l-0,2.109c-0,1.631 0.768,2.301 2.588,2.301l18.21,-0l-0,4.409l-19.361,-0c-5.081,-0 -6.517,-2.063 -6.517,-6.805l-0,-8.914c-0,-4.697 1.15,-6.806 6.517,-6.806l17.206,-0c5.368,-0 6.516,1.869 6.516,6.806l-0,6.9l-25.159,-0Zm20.365,-7.477c-0,-1.294 -0.382,-1.82 -1.628,-1.82l-17.107,-0c-1.247,-0 -1.63,0.526 -1.63,1.82l-0,3.068l20.365,-0l-0,-3.068Z" style="fill:#d0103a;fill-rule:nonzero;"/><path d="M145.125,68.42c-1.246,-0 -2.587,1.149 -2.587,2.014l0,16.102l-5.368,-0l0,-14.33c0,-5.033 2.205,-8.195 7.521,-8.195l7.623,-0l0,4.409l-7.189,-0Z" style="fill:#d0103a;fill-rule:nonzero;"/><path d="M155.379,64.011l5.08,0l0,22.525l-5.08,0l0,-22.525Zm0.096,-8.147l4.889,0l0,4.983l-4.889,0l0,-4.983Z" style="fill:#d0103a;fill-rule:nonzero;"/><path d="M222.52,86.536l0,-16.487c0,-1.151 -0.193,-1.629 -1.391,-1.629l-16.011,-0c-1.391,-0 -1.871,0.478 -1.871,1.869l0,16.247l-5.081,-0l-0,-22.525l23.729,-0c3.883,0.144 5.703,1.677 5.703,6.038l-0,16.487l-5.078,-0Z" style="fill:#d0103a;fill-rule:nonzero;"/><path d="M182.422,69.841c-0.084,1.553 -0.473,4.961 -0.709,6.571c-1.285,8.203 -4.305,15.374 -8.263,21.296c-0.112,0.175 -0.229,0.352 -0.344,0.526c-0.016,0.022 -0.032,0.042 -0.043,0.063c-0.791,1.18 -1.635,2.295 -2.517,3.344c-0.114,0.142 -0.233,0.279 -0.349,0.417c-0.039,0.042 -0.074,0.084 -0.109,0.126c-5.051,5.99 -11.062,10.245 -16.873,12.415c-2.998,1.402 -5.016,2.015 -5.016,2.015c21.801,-4.5 34.293,-26.026 35.733,-46.773l-1.51,0Z" style="fill:#dcdddd;fill-rule:nonzero;"/><path d="M175.104,76.601c-2.053,12.846 -9.453,23.757 -18.453,30.017c-4.359,3.033 -9.086,4.371 -13.261,4.371c-1.649,0 -3.228,-0.235 -4.697,-0.709c-7.048,-2.277 -11.937,-9.367 -13.263,-18.901c0.759,12.02 6.24,21.626 15.314,24.558c13.791,3.703 36.867,-12.229 41.11,-39.314c0.237,-1.61 0.629,-5.206 0.713,-6.759l-6.825,-0.023c-0.102,1.541 -0.382,5.152 -0.638,6.76Z" style="fill:url(#_Linear1);fill-rule:nonzero;"/><use xlink:href="#_Image2" x="174" y="68.88" width="10px" height="4px"/><path d="M155.156,45.332c-2.483,0.398 -4.739,1.185 -6.708,2.098c-2.348,1.872 -3.587,3.521 -3.587,3.521c-0,0 4.58,-4.441 11.233,-5.666c-0.312,0.012 -0.629,0.023 -0.938,0.047" style="fill:#c7c8c9;fill-rule:nonzero;"/><path d="M143.957,109.91c-13.046,-2.246 -16.106,-17.027 -16.106,-17.027c-0,0 0.663,4.172 3.13,8.444c2.903,4.225 7.089,7.938 12.976,8.583" style="fill:#747678;fill-rule:nonzero;"/><path d="M145.391,110.107c0.004,-0.002 0.008,-0.002 0.013,-0.002l-0.003,0c-0.002,0 -0.006,0 -0.01,0.002" style="fill:#747678;fill-rule:nonzero;"/><path d="M138.702,109.559c2.252,0.727 4.769,0.865 7.408,0.454c-13.677,0.256 -19.092,-15.438 -20.523,-20.717c0.907,10.231 5.829,17.91 13.115,20.263" style="fill:#d5d6d6;fill-rule:nonzero;"/><path d="M144.209,48.842c-2.465,2.159 -3.757,3.945 -3.757,3.945c-0,0 6.03,-6.062 14.704,-7.455c-4.193,0.324 -7.948,1.824 -10.947,3.51" style="fill:#909193;fill-rule:nonzero;"/><path d="M168.27,48.6c-1.881,-1.912 -4.119,-3.33 -6.672,-4.155c-6.914,-2.237 -15.109,0.522 -22.381,7.373c-1.454,1.474 -2.314,2.504 -2.314,2.504c-0,-0 14.937,-15.739 31.367,-5.722" style="fill:#747678;fill-rule:nonzero;"/><path d="M181.842,62.61l1.648,-0c-1.386,-11.103 -7.133,-20.035 -17.605,-22.062c0.365,0.092 0.727,0.185 1.08,0.302c7.725,2.37 13.336,10.668 14.877,21.76" style="fill:#dcdddd;fill-rule:nonzero;"/><path d="M141.733,48.972c6.655,-5.152 13.823,-7.036 20.016,-5.037c7.236,2.338 12.005,9.3 13.413,18.675l6.68,0c-1.541,-11.092 -7.152,-19.39 -14.877,-21.761c-1.867,-0.603 -3.793,-0.894 -5.748,-0.894c-6.595,0 -13.491,3.32 -19.484,9.017Z" style="fill:url(#_Linear3);fill-rule:nonzero;"/><path d="M194.623,68.959c-0.107,-0.917 -0.303,-1.706 -0.623,-2.359c-0.002,-0.002 -0.002,-0.003 -0.002,-0.004c-0.174,-0.351 -0.383,-0.666 -0.629,-0.944c-0.014,-0.013 -0.027,-0.023 -0.039,-0.037c-0.24,-0.261 -0.514,-0.492 -0.83,-0.689c-0.107,-0.066 -0.227,-0.122 -0.342,-0.181c-0.064,-0.033 -0.123,-0.071 -0.191,-0.101c-0.061,-0.028 -0.131,-0.049 -0.196,-0.075c-0.132,-0.054 -0.261,-0.109 -0.406,-0.155c-0.326,-0.104 -0.691,-0.182 -1.078,-0.245c-0.617,-0.102 -1.303,-0.158 -2.082,-0.158l-17.637,-0c-2.965,-0 -4.683,0.725 -5.603,2.257c-0.657,1.092 -0.913,2.593 -0.913,4.549l-0,8.914c-0,3.981 1.092,6.077 4.5,6.631c0.306,0.052 1.836,0.072 3.077,0.078c0.581,-1.414 1.106,-2.874 1.552,-4.386c-0.807,0.014 -2.743,0.069 -3.395,-0.129c-0.441,-0.263 -0.654,-0.79 -0.654,-1.62l-0,-10.064c-0,-0.676 0.109,-1.138 0.387,-1.43c0.253,-0.266 0.646,-0.391 1.242,-0.391l0.939,-0l-0,-0.001l13.604,-0l-0,0.001l2.613,-0c1.344,-0 1.727,0.527 1.727,1.821l-0,10.064c-0,1.295 -0.383,1.822 -1.727,1.822l-6.137,-0c-0.419,1.487 -0.896,2.958 -1.429,4.409l7.855,-0c5.08,-0 6.518,-2.109 6.518,-6.805l-0,-8.914c-0,-0.674 -0.036,-1.289 -0.1,-1.858" style="fill:#d0103a;fill-rule:nonzero;"/></g><defs><linearGradient id="_Linear1" x1="0" y1="0" x2="1" y2="0" gradientUnits="userSpaceOnUse" gradientTransform="matrix(20.9618,27.9132,-27.9132,20.9618,138.67,65.1284)"><stop offset="0" style="stop-color:#909193;stop-opacity:1"/><stop offset="0.36" style="stop-color:#c7c8c9;stop-opacity:1"/><stop offset="0.46" style="stop-color:#fff;stop-opacity:1"/><stop offset="0.55" style="stop-color:#c7c8c9;stop-opacity:1"/><stop offset="1" style="stop-color:#747678;stop-opacity:1"/></linearGradient><image id="_Image2" width="10px" height="4px" xlink:href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAoAAAAECAYAAAC3OK7NAAAACXBIWXMAAA7EAAAOxAGVKw4bAAAAeklEQVQImU3GTQ6CMBCA0W/oj4U1LjVIInr/tdErEO9ippTCuDO+1RMzY99327aNfyKCiPzuAZvnN4/nC9UPWZWcC7ooi2b6Y8/pfMabGS442nSgcUKMgdRWutJRSuE+XZluE15EWNeK845IoKHBuUoMgZoSwzhyGQa+bFIt3aKQ8ZAAAAAASUVORK5CYII="/><linearGradient id="_Linear3" x1="0" y1="0" x2="1" y2="0" gradientUnits="userSpaceOnUse" gradientTransform="matrix(19.0815,25.4093,-25.4093,19.0815,158.333,47.5029)"><stop offset="0" style="stop-color:#909193;stop-opacity:1"/><stop offset="0.36" style="stop-color:#c7c8c9;stop-opacity:1"/><stop offset="0.46" style="stop-color:#fff;stop-opacity:1"/><stop offset="0.55" style="stop-color:#c7c8c9;stop-opacity:1"/><stop offset="1" style="stop-color:#747678;stop-opacity:1"/></linearGradient></defs></svg>~;
    print "<!DOCTYPE html>\n<html lang=\"".e($ENV{HL})."\"><head><meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"$csp\">\n";
    print "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\">\n<title>ceterion netscaler-quickcheck: ".e($host)."</title>\n<style>\n$css\n</style></head><body><main>\n";
    print "<div class=\"top\">$logo<div><h1>netscaler-quickcheck</h1><div class=\"hn\">".e($host)."</div></div></div>\n"; print "<div class=\"mono hl\">".e($head)."</div>\n" if defined $head;
    print "<div class=\"tiles\"><div class=\"tile $acl\"><b>".e($action eq "" ? "-" : $action)."</b><span>".e($act)."</span></div>";
    print "<div class=\"tile red\"><b>$nr</b><span>".e($ENV{T_RED} =~ s/[\[\]]//gr)."</span></div><div class=\"tile yel\"><b>$ny</b><span>".e($ENV{T_YEL} =~ s/[\[\]]//gr)."</span></div><div class=\"tile org\"><b>$no</b><span>".e($ENV{T_ORG} =~ s/[\[\]]//gr)."</span></div>";
    for my $k (qw(build window coverage runtime)) { print "<div class=\"tile\"><b class=\"mono\">".e($kv{$k})."</b><span>".e($k)."</span></div>" if defined $kv{$k} && $kv{$k} ne "" }
    print "</div>\n<h2>".e($ENV{L_OVER})."</h2>\n";
    if (@ov) { print "<ol class=\"ov\">\n"; for my $x (sort { ($a->{c} eq "red" ? 0 : 1) <=> ($b->{c} eq "red" ? 0 : 1) } @ov) { print "<li><span class=\"tg ".$x->{c}."\">".e($x->{tag} =~ s/[\[\]]//gr)."</span><a href=\"#".$x->{id}."\">".e($x->{x})."</a></li>\n" } print "</ol>\n" }
    else { print "<div class=\"p\">".e($ENV{L_NONE})."</div>\n" }
    print "<h2>".e($ENV{L_REP})."</h2>\n" unless @n && $n[0]{t} eq "h";
    sub det { my ($d,$open)=@_; return unless @$d; print "<details".($open ? " open" : "")."><summary>".lbl($ENV{L_DET}, scalar(@$d))."</summary><pre>".join("\n", map { e($_) } @$d)."</pre></details>\n" }
    for my $x (@n) {
      if ($x->{t} eq "h") { print "<h2>".e($x->{x})."</h2>\n" }
      elsif ($x->{t} eq "f") { print "<div class=\"f ".$x->{c}."\"".($x->{id} ? " id=\"".$x->{id}."\"" : "")."><span class=\"tg\">".e($x->{tag} =~ s/[\[\]]//gr)."</span><span class=\"x\">".e($x->{x})."</span></div>\n"; det($x->{d}, $x->{c} eq "red") }
      elsif ($x->{t} eq "pre") { det($x->{d}, 0) }
      elsif ($x->{t} eq "act") { print "<div class=\"act f $acl\">".e($x->{x})."</div>\n" }
      elsif ($x->{t} eq "res") { print "<pre>".e($x->{x})."</pre>\n" }
      elsif ($x->{t} eq "tab") { my $r=$x->{r}; print "<details".(@$r <= 30 ? " open" : "")."><summary>".lbl($ENV{L_ADDR}, scalar(@$r))."</summary><table>\n"; print "<tr><td>".e($_->[0])."</td><td>".e($_->[1])."</td><td>".e($_->[2])."</td></tr>\n" for @$r; print "</table></details>\n" }
      else { print "<div class=\"p\">".e($x->{x})."</div>\n" } }
    my ($ver)=defined $head ? ($head =~ /^ns_quickcheck (\S+)/) : (); my ($rs)=defined $head ? ($head =~ / (?:regeln|rules)=(\S+)/) : ();
    print "<div class=\"foot\">netscaler-quickcheck ".e($ver).(defined $rs ? " (".e($rs).")" : "").", Apache 2.0, ceterion AG: <a href=\"https://ceterion.com/netscaler-quickcheck\" rel=\"noopener noreferrer\">ceterion.com/netscaler-quickcheck</a><br>".lbl($ENV{L_NOTE}, $ENV{SRCNAME})."</div>\n</main></body></html>\n";
  ' "$1" > "$2" 2>/dev/null && [ -s "$2" ] && chmod 600 "$2" 2>/dev/null
}
# --html <datei>: vorhandenen Text-Report umwandeln, ohne Lauf; die HTML-Datei liegt neben der Quelle
if [ -n "$HTML_FILE" ]; then
  [ -f "$HTML_FILE" ] && [ -r "$HTML_FILE" ] || { echo "$(msg ERR_HTML_FILE_UNREADABLE "$HTML_FILE")" >&2; rm -rf "$WORK" 2>/dev/null; exit 3; }
  case "$HTML_FILE" in *.txt) _ho="${HTML_FILE%.txt}.html" ;; *) _ho="$HTML_FILE.html" ;; esac
  if html_report "$HTML_FILE" "$_ho"; then echo "$(msg HTML_WRITTEN_NOTE "$_ho")"; rm -rf "$WORK" 2>/dev/null; exit 0
  else echo "$(msg ERR_HTML_FAILED "$_ho")" >&2; rm -f "$_ho" 2>/dev/null; rm -rf "$WORK" 2>/dev/null; exit 3; fi
fi

free_kb() { df -k "$1" 2>/dev/null | awk 'NR==2 { print $4 }'; }
# --- Laufsperre (18.17) --------------------------------------------------------
# Ein Lauf je Reportverzeichnis: zwei gleichzeitige Laeufe (Cron und Handlauf, oder ein Lauf, der laenger als das
# Cron-Intervall dauert) schreiben dieselben kumulierten Listen. mkdir ist atomar; die Sperre ist ein Verzeichnis
# ns_quickcheck.lock mit pid und since. Verwaist = PID laeuft nicht mehr oder Sperre aelter als LOCK_MAX_MIN.
LOCK_DIR=""; LOCK_STALE_PID=""
lock_release() { [ -n "$LOCK_DIR" ] && [ "$(cat "$LOCK_DIR/pid" 2>/dev/null)" = "$$" ] && rm -rf "$LOCK_DIR" 2>/dev/null; LOCK_DIR=""; }
lock_take() {
  [ -d "$1" ] && [ -w "$1" ] || return 0
  _ld="$1/ns_quickcheck.lock"
  case "${LOCK_MAX_MIN:-120}" in ''|*[!0-9]*) _lmax=120 ;; *) _lmax=$LOCK_MAX_MIN ;; esac
  if mkdir "$_ld" 2>/dev/null; then :
  else
    _lp=$(cat "$_ld/pid" 2>/dev/null)
    _lold=$(find "$_ld" -maxdepth 0 -mmin +"$_lmax" 2>/dev/null)
    _lfresh=$(find "$_ld" -maxdepth 0 -mmin -2 2>/dev/null)
    # ohne pid-Datei und juenger als zwei Minuten: der andere Lauf legt die Sperre gerade an
    if [ -z "$_lp" ] && [ -n "$_lfresh" ]; then LOCK_BUSY_PID="?"; return 1; fi
    if [ -n "$_lp" ] && [ -z "$_lold" ] && kill -0 "$_lp" 2>/dev/null; then LOCK_BUSY_PID="$_lp"; return 1; fi
    rm -rf "$_ld" 2>/dev/null; mkdir "$_ld" 2>/dev/null || { LOCK_BUSY_PID="${_lp:-?}"; return 1; }
    LOCK_STALE_PID="${_lp:-?}"
  fi
  echo "$$" > "$_ld/pid"; date '+%Y-%m-%d %H:%M:%S' > "$_ld/since"; chmod 700 "$_ld" 2>/dev/null
  LOCK_DIR="$_ld"; return 0
}
trap 'lock_release; rm -rf "$WORK"' EXIT INT TERM HUP


# --- Anonymisierung -------------------------------------------------------------
# Zuordnungstabelle je Appliance neben der Regeldatei: <art> TAB <original> TAB <ersatz>; stabil ueber Laeufe, Rechte 600.
# Ersetzt werden interne Adressen (ns.conf: NSIP, SNIP, vServer, Server, HA-Peer, dazu jede RFC-1918-Adresse im Text),
# Hostnamen, System-User ausser nsroot, Auth-Server-Namen, DNS-Suffixe, E-Mail-Adressen. Angreifer-Werte aus der
# Regeldatei, Hashes, Pfade, Zeitstempel und Regelstaende bleiben. Schadensbegrenzung, kein Beweis: Stichprobe vor Weitergabe.
ANON_MAP="$(dirname "$RULES_FILE")/ns_quickcheck.anon.${HOST}.map"
# 18.18: Domains von Herstellern und Diensten, die keinen Betreiber kennzeichnen: fuer sie gibt es keine Domain-Maskierung
# (einzelne FQDNs aus der Config, etwa ein Mandantenname davor, werden weiter als Ganzes ersetzt)
ANON_PUBLIC_DOM_RE='^(citrix|netscaler|cloud|microsoft|microsoftonline|windows|azure|office|office365|live|outlook|google|googleapis|gstatic|github|githubusercontent|ceterion|digicert|letsencrypt|sectigo|globalsign|okta|duosecurity|amazonaws|akamai|cloudflare|example)[.](com|net|org)$'
ANON_RESERVED='^(OK|INFO|WARN|GELB|ROT|ORANGE|TRUST|ACTION|RESULT|HINWEIS|NOTE|RED|YELLOW|user|root|nsroot|admin|none|null|true|false|host|ip|mail|bis|ab|seit|neu|ja|nein|und|oder|von|aus|auf|mit|im|in|an|zu|der|die|das|den|dem|des|ein|eine|the|and|for|not|until|since|from|new|yes|no|of|to|log|conf|json|txt|tsv)$'
# dazu alle Kennungen beider Kataloge (TAG_*), damit kein Konto namens "yellow" die Markierung maskiert
cat "$MSG_DE" "$MSG_FILE" 2>/dev/null | awk -F'\t' '/^TAG_/ { t=$2; gsub(/\[|\]/, "", t); print t }' | sort -u > "$WORK/tags.txt"
_tags=$(tr '\n' '|' < "$WORK/tags.txt" | sed 's/|$//'); _rest=$(printf '%s' "$ANON_RESERVED" | sed 's/^\^(//')
[ -n "$_tags" ] && ANON_RESERVED="^(${_tags}|${_rest}"
anon_add() { # art original
  [ -n "$2" ] || return 0
  if [ "$1" = host ]; then [ "${#2}" -ge 4 ] || return 0; fi
  if [ "$1" = user ] || [ "$1" = mail ]; then
    [ "${#2}" -ge 3 ] || return 0                          # Konten unter 3 Zeichen (z. B. "-") nie maskieren: zu viele Treffer im Fliesstext
    echo "$2" | grep -qiE "$ANON_RESERVED" && return 0     # reservierte Woerter des Reports nie als Konto behandeln
  fi
  grep -qF "	$2	" "$ANON_MAP" 2>/dev/null && return 0
  n=$(grep -c "^$1	" "$ANON_MAP" 2>/dev/null); n=$((n+1))
  case "$1" in
    ip)   if [ "$n" -le 254 ]; then r="198.51.100.$n"; else r="203.0.113.$((n-254))"; fi ;;
    host) r="gw-$(printf '%02d' "$n")" ;;
    user) r="user$(printf '%02d' "$n")" ;;
    dom)  r="example$n.net" ;;
    mail) r="user$n@example.net" ;;
    obj)  r="obj$(printf '%03d' "$n")" ;;
    theme) r="theme$(printf '%02d' "$n")" ;;
  esac
  printf '%s\t%s\t%s\n' "$1" "$2" "$r" >> "$ANON_MAP"
}
# anon_add_many <art>: Werte von stdin (eine je Zeile), ein awk-Durchlauf statt drei Prozesse je Wert (18.5); gleiche Regeln wie anon_add
anon_add_many() {
  _am="$ANON_MAP"; [ -f "$_am" ] || : > "$_am"
  # perl statt awk: Varianten desselben Kontos (Rohform, Umlaute, gepunktete Form, Kleinschreibung) bekommen denselben Ersatz
  ART="$1" RES="$ANON_RESERVED" MAPF="$_am" perl -e '
    my ($art,$res,$mapf)=($ENV{ART},$ENV{RES},$ENV{MAPF}); my (%seen,%bykey,$n); $n=0;
    sub key { my $v=lc shift; $v =~ s/[^\x20-\x7e]/./g; return $v }
    open(my $m,"<",$mapf) or die; while (<$m>) { chomp; my @f=split /\t/; next unless @f>=3; $seen{$f[1]}=1; if ($f[0] eq $art) { $n++; $bykey{key($f[1])} //= $f[2] } } close $m;
    open(my $o,">>",$mapf) or die;
    while (my $v=<STDIN>) { chomp $v; next if $v eq ""; next if $seen{$v}; $seen{$v}=1;
      if ($art eq "user" || $art eq "mail") { next if length($v) < 3; next if $res ne "" && $v =~ /$res/i }
      if ($art eq "host") { next if length($v) < 4 }
      my $k=key($v); my $r;
      if (exists $bykey{$k}) { $r=$bykey{$k} }
      else { $n++;
        $r = $art eq "ip" ? ($n<=254 ? "198.51.100.$n" : "203.0.113.".($n-254)) : $art eq "host" ? sprintf("gw-%02d",$n) : $art eq "user" ? sprintf("user%02d",$n)
           : $art eq "dom" ? "example$n.net" : $art eq "mail" ? "user$n\@example.net" : $art eq "obj" ? sprintf("obj%03d",$n) : $art eq "theme" ? sprintf("theme%02d",$n) : "$art$n";
        $bykey{$k}=$r }
      print $o "$art\t$v\t$r\n" } close $o'
}
# --- eigene Namen und Domains (18.20) -------------------------------------------
# Was dem Betreiber gehoert, kommt aus zwei Quellen: ns.conf (cfg_collect) und OWN_DOMAINS. Namen aus Logzeilen sind
# Absender-Werte (Host-Header, Seiten-URL eines CSP-Reports): sie gelten nur als eigen, wenn sie unter einer eigenen
# Domain liegen oder in der Config stehen. Bis 18.19 galt jeder solche Name als eigener Host; ein Scanner konnte so
# fremde Domains in die Zuordnungstabelle bringen.
cfg_emit() { [ -n "$2" ] && printf '%s\t%s\n' "$1" "$2" >> "$WORK/anon_cfg.tsv"; return 0; }
cfg_collect() {
  [ -f "$WORK/anon_cfg.tsv" ] && return 0
  : > "$WORK/anon_cfg.tsv"
  cfg_emit host "$HOST"
  if [ -r "$NSCONF" ]; then
    for v in $(cg '^set ns hostName ' | awk '{print $4}'); do cfg_emit host "$v"; done
    for v in $(cg '^add ns ip6? ' | awk '{print $4}'); do cfg_emit ip "$v"; done
    for v in $(cg '^add (lb|cs|vpn|authentication|gslb|cr) vserver ' | awk '{print $5}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'); do cfg_emit ip "$v"; done
    for v in $(cg '^add server ' | awk '{print $4}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'); do cfg_emit ip "$v"; done
    for v in $(cg '^add HA node ' | awk '{print $5}'); do cfg_emit ip "$v"; done
    # bekannte Backdoor-Konten bleiben lesbar (sie sind Befund, kein Betreiberdatum)
    for v in $(cg '^add system user ' | awk '{print $4}' | grep -vE '^(nsroot|sec_monitor|gw_health)$'); do cfg_emit user "$v"; done
    for v in $(cg ' -serverName ' | sed 's/.*-serverName \([^ ]*\).*/\1/' | grep -v '^$'); do cfg_emit dom "$v"; done
    for v in $(cg '^add dns suffix ' | awk '{print $4}'); do cfg_emit dom "$v"; done
    # Objektnamen: add <modul> <typ> <name> ... (vServer, Policies, Actions, Profile, Server, Servicegroups, Zertifikate);
    # nur Namen ab 4 Zeichen, die nicht Stock-Bezeichner sind
    cg '^add (lb|cs|vpn|authentication|gslb|cr|responder|rewrite|appfw|ssl|dns|audit|system|cache|policy|appflow|ns) (vserver|policy|action|profile|server|servicegroup|service|certkey|label|expression|monitor|group|cmdPolicy|samlAction|samlIdPProfile|ldapAction|radiusAction|loginSchema|sessionAction|sessionPolicy|trafficAction|trafficPolicy|tacacsAction|certAction|OAuthAction|OAuthIDPProfile|portaltheme|variable|tcpParam) ' \
      | awk '{print $4}' | sed 's/^"//; s/"$//' | awk 'length($0) >= 4' | grep -vE '^(nsroot|Default|Greenbubble|Caxton|RfWebUI|X1|DEFAULT|NOPOLICY|ns_true|ns_false|HTTP|SSL|TCP)$' | sort -u \
      | while IFS= read -r v; do cfg_emit obj "$v"; done
    # FQDNs aus Server-Objekten, Monitoren und Auth-Aktionen; Zertifikats- und Schluesseldateien; DN-Komponenten
    for v in $(cg '^add server ' | awk '{print $4}' | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'); do cfg_emit dom "$v"; done
    for v in $(cg ' -(destIP|serverName|lbSite|hostname|hostName) ' | sed 's/.*-\(destIP\|serverName\|lbSite\|hostname\|hostName\) \([^ ]*\).*/\2/' | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'); do cfg_emit dom "$v"; done
    for v in $(cg '^add ssl certKey ' | grep -oE '(-cert|-key) "?[^" ]+' | awk '{print $2}' | tr -d '"' | grep -E '\.(pem|crt|cer|key|pfx|p12|der)$' | sort -u); do cfg_emit obj "$v"; done
    for v in $(cg '^add server ' | awk '{print $3}'); do cfg_emit obj "$v"; done
    for v in $(cg ' -serverIP ' | sed 's/.*-serverIP \([0-9.]*\).*/\1/' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'); do cfg_emit ip "$v"; done
    for v in $(cg ' -(bindDn|ldapBase|searchFilter|ssoNameAttribute) ' | grep -oiE 'dc=[A-Za-z0-9-]+' | sed 's/^[dD][cC]=//' | awk 'length($0) >= 3' | sort -u); do cfg_emit obj "$v"; done
    # Hostnamen aus URLs in Config-Werten (wihome, storefronturl, homePage, Redirects) und NT-/DNS-Domaenen
    for v in $(cg '' | grep -oiE 'https?://[A-Za-z0-9.-]+' | sed 's#^[hH][tT][tT][pP][sS]*://##' | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' | sort -u); do cfg_emit dom "$v"; done
    for v in $(cg ' -(ntDomain|domain|dnsSuffix|emailDomain|defaultAuthenticationGroup) ' | grep -oE -- '-(ntDomain|domain|dnsSuffix|emailDomain|defaultAuthenticationGroup) "?[^" ]+' | awk '{print $2}' | tr -d '"' | awk 'length($0) >= 3' | sort -u); do cfg_emit dom "$v"; done
    for v in $(cg ' -(bindDn|ldapBase) ' | grep -oiE '(cn|ou)=[A-Za-z0-9 ._-]+' | sed 's/^[cC][nN]=//; s/^[oO][uU]=//' | awk 'length($0) >= 4' | sort -u); do cfg_emit obj "$v"; done
    # Theme-Verzeichnisse ausserhalb der Stock-Themes
    for v in $(ls "$ROOT/var/netscaler/logon/themes" 2>/dev/null | grep -vE '^(Default|Greenbubble|Caxton|RfWebUI|X1|default|greenbubble|caxton|rfwebui|x1)$'); do cfg_emit theme "$v"; done
  fi
}
own_build() {
  [ -f "$WORK/anon_own.txt" ] && return 0
  cfg_collect
  awk -F'\t' '($1=="dom" || $1=="host" || $1=="obj") && $2 ~ /^[A-Za-z0-9-]+([.][A-Za-z0-9-]+)+$/ && $2 !~ /^[0-9.]+$/ { print tolower($2) }' "$WORK/anon_cfg.tsv" | sort -u > "$WORK/anon_cfgnames.txt"
  # registrierbare Domain je Config-Name: letzte zwei Labels, bei Endungen wie co.uk drei; Dateinamen und kurze Labels zaehlen nicht
  awk '{ n = split($0, p, "."); k = 2
      if (p[n] !~ /^[a-z]+$/ || p[n] ~ /^(pem|crt|cer|key|pfx|der|csr|txt|conf|log|gz|html|js|css|php|xml|json)$/) next
      if (n >= 3 && length(p[n]) == 2 && (p[n-1]=="co" || p[n-1]=="com" || p[n-1]=="org" || p[n-1]=="net" || p[n-1]=="gov" || p[n-1]=="ac" || p[n-1]=="edu")) k = 3
      if (length(p[n-k+1]) < 4) next; r = p[n-k+1]; for (i = n-k+2; i <= n; i++) r = r "." p[i]; print r }' "$WORK/anon_cfgnames.txt" | grep -viE "$ANON_PUBLIC_DOM_RE" | grep -viE "${ATTACKER_DOM_RE:-^\$}" > "$WORK/anon_own.tmp"
  for _od in $OWN_OK; do printf '%s\n' "$_od" >> "$WORK/anon_own.tmp"; done
  sort -u "$WORK/anon_own.tmp" | grep . > "$WORK/anon_own.txt"; return 0
}
# is_own_name <name>: steht in der Config oder liegt unter einer eigenen Domain
is_own_name() { own_build; _on=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
  grep -qxF "$_on" "$WORK/anon_cfgnames.txt" 2>/dev/null && return 0
  awk -v n="$_on" 'BEGIN { r = 1 } { d = $0; if (n == d || (length(n) > length(d) && substr(n, length(n) - length(d)) == "." d)) r = 0 } END { exit r }' "$WORK/anon_own.txt"; }
anon_map_build() {
  [ -f "$ANON_MAP" ] || { : > "$ANON_MAP"; chmod 600 "$ANON_MAP" 2>/dev/null; }
  own_build
  anon_add host "$HOST"; [ -n "$HAPEER" ] && anon_add ip "$HAPEER"
  # Host-Header-Werte aus Injection-Zeilen: eine Adresse gilt wie bisher als die des Gateways; ein Name nur, wenn er eigen ist (18.20)
  if [ -n "${INJ:-}" ]; then
    printf '%s\n' "$INJ" | grep -aoE '(Hostname|Host): *[A-Za-z0-9.-]+' | awk -F': *' '{print $2}' | sort -u | while IFS= read -r v; do
      echo "$v" | grep -qiE "${ATTACKER_IP_RE:-^\$}|${ATTACKER_DOM_RE:-^\$}" && continue
      echo "$HOSTS" | grep -qx "$v" && continue
      if echo "$v" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then anon_add ip "$v"; elif is_own_name "$v"; then anon_add dom "$v"; fi; done
  fi
  # Namen aus CSP-Reports und Responder-Zeilen: nur die eigenen (Block 4 hat sie nach hosts_own.txt sortiert), nie ein Wert der Angreifer-Listen
  [ -s "$WORK/hosts_own.txt" ] && for v in $(sort -u "$WORK/hosts_own.txt" | head -20); do
    echo "$v" | grep -qiE "${ATTACKER_DOM_RE:-^\$}" && continue; anon_add host "$v"; done
  while IFS="$(printf '\t')" read -r _ck _cv; do anon_add "$_ck" "$_cv"; done < "$WORK/anon_cfg.tsv"
  # Eigene Domains als Art "reg" mit Ersatz exdomN.net (18.19); seit 18.20 nur noch aus own_build
  [ -s "$WORK/anon_own.txt" ] && MAPF="$ANON_MAP" perl -e 'my (%have,$n); $n=0; open(my $m,"<",$ENV{MAPF}) or exit 0;
    while (<$m>) { chomp; my @f=split /\t/; if (@f>=3 && $f[0] eq "reg") { $have{lc $f[1]}=1; $n++ } } close $m;
    open(my $o,">>",$ENV{MAPF}) or exit 0; while (my $v=<STDIN>) { chomp $v; $v=lc $v; next if $v eq "" || $have{$v}; $have{$v}=1; $n++; print $o "reg\t$v\texdom$n.net\n" } close $o' < "$WORK/anon_own.txt"
  return 0
}
anon_apply() { # infile outfile
  # dynamisch: RFC-1918-Adressen und E-Mail-Adressen im Text nachtragen, dann perl-Ersetzung, laengste Werte zuerst
  grep -oE '\b(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}\b' "$1" 2>/dev/null | sort -u | anon_add_many ip
  grep -oE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' "$1" 2>/dev/null | sort -u | anon_add_many mail
  _np=$(msg TRUST_NOTE_FRAG X | sed 's/^ *//; s/X.*$//')
  own_build
  MAP="$ANON_MAP" OWNF="$WORK/anon_own.txt" CFGF="$WORK/anon_cfgnames.txt" OWNSET="$( [ -n "$OWN_OK" ] && echo 1 || echo 0 )" SECRETS="$WORK/anon.secrets" ANONMODE="${3:-report}" RESERVED="$ANON_RESERVED" MSG_COMMENT_REMOVED="$(msg HDR_ANON_COMMENT_REMOVED)" MSG_NOTE_PREFIX="$_np" perl -e '
    open(my $m,"<",$ENV{MAP}) or exit 1; my @r; my $res=$ENV{RESERVED}; while (<$m>) { chomp; my ($k,$o,$n)=split /\t/; next unless defined $n;
      if ($k eq "user" || $k eq "mail") { next if length($o) < 3; next if $o =~ /$res/i }   # ungueltige Altlasten der Tabelle (17.33): nie ersetzen
      push @r,[$k,$o,$n] } close $m;
    # 18.20: eigen ist, was in own_build steht. Tabelleneintraege aus aelteren Versionen, die aus Absender-Werten entstanden,
    # bleiben in der Datei, wirken aber nicht mehr: reg-Zeilen fremder Domains und deren dom-Zeile aus 18.18. Hat der Betreiber
    # OWN_DOMAINS gesetzt (OWNSET), dazu FQDN-foermige host-Zeilen, die weder in der Config stehen noch unter einer eigenen Domain
    # liegen; ohne OWN_DOMAINS bleibt der einzelne Name maskiert, weil er der eigene Gateway-Name sein kann.
    my (%own,%cfgn,%regall);
    if (open(my $of,"<",$ENV{OWNF})) { while (<$of>) { chomp; $own{lc $_}=1 if $_ ne "" } close $of }
    if (open(my $cf,"<",$ENV{CFGF})) { while (<$cf>) { chomp; $cfgn{lc $_}=1 if $_ ne "" } close $cf }
    sub under_own { my $x=lc shift; for my $d (keys %own) { return 1 if $x eq $d || (length($x) > length($d) && substr($x, -(length($d)+1)) eq ".$d") } return 0 }
    for my $e (@r) { $regall{lc $e->[1]}=1 if $e->[0] eq "reg" }
    @r = grep { my ($k,$o)=($_->[0], lc $_->[1]);
      !( ($k eq "reg" && !$own{$o}) || ($k eq "dom" && $regall{$o} && !$own{$o})
         || ($ENV{OWNSET} eq "1" && $k eq "host" && $o =~ /^[a-z0-9-]+(?:[.][a-z0-9-]+)+$/ && $o !~ /^[0-9.]+$/ && !$cfgn{$o} && !under_own($o)) ) } @r;
    @r = sort { length($b->[1]) <=> length($a->[1]) } @r; my $sec=0;
    my (%map_ip,%map_host,%map_user,%map_reg,@a_ip,@a_host,@a_host_long,@a_user);
    for my $e (@r) { my ($k,$o,$n)=@$e;
      $map_reg{lc $o}=$n if $k eq "reg";   # 18.19: registrierbare Betreiber-Domains, auch als Token (unten) ersetzt
      if ($k eq "ip") { next if exists $map_ip{$o}; $map_ip{$o}=$n; push @a_ip, quotemeta($o) }
      elsif ($k eq "host") { next if length($o) < 4; next if exists $map_host{lc $o}; $map_host{lc $o}=$n; push @a_host, quotemeta($o); push @a_host_long, quotemeta($o) if $o =~ /\./ || length($o) >= 8 }
      else { next if exists $map_user{lc $o}; $map_user{lc $o}=$n; push @a_user, quotemeta($o) } }
    my $re_host = @a_host ? join("|", @a_host) : ""; my $re_host_long = @a_host_long ? join("|", @a_host_long) : "";
    # 18.18/18.19: FQDNs stehen in Payloads und Dateinamen auch mit _ oder - statt Punkt (ein Absender schrieb den Zielnamen
    # so in seinen Marker). %emb: diese Schreibweisen jedes FQDN-foermigen Tabellenwerts der Arten dom, host und obj, ueberall
    # ersetzt. @regs: Namen unter einer registrierbaren Betreiber-Domain (Art reg), auch wenn der Host nicht in der Tabelle steht:
    # in der Punkt-Schreibweise der ganze Name samt Subdomains, mit _ oder - nur Label und Endung (dort ist die Grenze zur
    # Subdomain nicht erkennbar).
    my (%emb,@a_emb,@regs);
    for my $e (@r) { my ($k,$o,$n)=@$e; next unless $k eq "dom" || $k eq "host" || $k eq "obj";
      next unless $o =~ /^[A-Za-z0-9-]+(?:[.][A-Za-z0-9-]+)+$/; next if $o =~ /^[0-9.]+$/; next if length($o) < 8;
      next if $k eq "obj" && $o =~ /[.](?:pem|crt|cer|key|pfx|der|csr|txt|conf|log|gz|html|js|css|php|xml|json)$/i;
      for my $sep ("_","-") { (my $o2=$o) =~ s/[.]/$sep/g; (my $n2=$n) =~ s/[.]/$sep/g; next if exists $emb{lc $o2}; $emb{lc $o2}=$n2; push @a_emb, quotemeta($o2) } }
    for my $R (sort { length($b) <=> length($a) } keys %map_reg) { my @p=split /[.]/, $R; next unless @p >= 2;
      my ($rl,$rt)=split /[.]/, $map_reg{$R}, 2; next unless defined $rt && $rt ne "";
      my $labq=quotemeta($p[0]); my @tl=@p[1..$#p]; my $tdot=join("[.]", map { quotemeta($_) } @tl); my $tsep=join("[._-]", map { quotemeta($_) } @tl);
      push @regs, [qr/(?<![A-Za-z0-9.-])(?:[A-Za-z0-9-]+[.])*$labq[.]$tdot(?![A-Za-z0-9-])/i, qr/(?<![A-Za-z0-9])$labq([._-])$tsep(?![A-Za-z0-9])/i, $rl, $rt] }
    my $re_emb = @a_emb ? join("|", @a_emb) : "";
    # mapu: Token mit Punkten zuerst als Ganzes, sonst Teil vor dem ersten Punkt (Konto vor Domain-Suffix), sonst unveraendert
    sub mapu { my $t=shift; my $k=lc $t; return $map_user{$k} if exists $map_user{$k};
      if ($t =~ /^(.*?)([.]+)$/) { my ($h,$r)=($1,$2); return $map_user{lc $h}.$r if exists $map_user{lc $h} }        # Konto vor Satzende "user01."
      if ($t =~ /^([A-Za-z0-9_-]+)(\..*)$/) { my ($h,$r)=($1,$2); return $map_user{lc $h}.$r if exists $map_user{lc $h} }  # Konto vor Domain-Suffix
      return $t }
    my $keys = "password|ldapBindDnPassword|radKey|tacacsSecret|secret|sharedSecret|clientSecret|pskKey|community|tsigKey|passplain|encryptionKey|kek|ikeKey";
    while (my $l=<STDIN>) {
      # Geheimnisse ohne Tabelle maskieren: Wert hinter einem Secret-Parameter, Wert vor -encrypted, verschluesselte Bloecke
      $sec += ($l =~ s/(-(?:$keys)\s+)("[^"]*"|\S+)/$1***/gi);
      $sec += ($l =~ s/(add system user \S+\s+)("[^"]*"|\S+)/$1***/i);
      $sec += ($l =~ s/(add snmp community\s+)("[^"]*"|\S+)/$1***/i);
      $sec += ($l =~ s/\b[0-9a-f]{40,}\b(?=.*-encrypted)/***/gi);
      $sec += ($l =~ s/(Session\s*Key\s*[:=]\s*)\S+/$1***/gi);
      $sec += ($l =~ s/((?:NSC_[A-Z_]+|SESSID|AAAC)=)[^;\s"]+/$1***/g);
      $l = $ENV{MSG_COMMENT_REMOVED} . "\n" if $ENV{ANONMODE} eq "file" && $l =~ /^#(?!NS[0-9])/;
      $l =~ s/ ?\Q$ENV{MSG_NOTE_PREFIX}\E[^\]]*\]//g;   # interne Bemerkung der Sperr- und Vertrauensliste nur im Original (Marker aus dem Katalog)
      # 18.5: ein Muster je Klasse (laengste zuerst, Alternation wird von perl zu einem Trie), Treffer per Hash nachgeschlagen
      # 18.6: Token statt Alternation fuer Adressen und Konten (Tabellen mit tausenden Eintraegen): je Token ein Hash-Zugriff
      if (%map_ip)   { $l =~ s/(?<![0-9.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9.])/exists $map_ip{$1} ? $map_ip{$1} : $1/ge }
      if ($re_host) { $l =~ s/(?<![A-Za-z0-9.-])($re_host)(?![A-Za-z0-9-])/$map_host{lc $1}/gi }   # Hostnamen auch in Dateinamen und vor Domain-Suffix
      # 18.19: Konten in UPN-Form (konto@domain) stehen als Ganzes in der Tabelle; das Token-Muster unten trennt am @ und
      # fand sie nie. Zuerst als Ganzes ersetzen, dann bleiben weder Kontoteil noch Domain stehen.
      if (%map_user) { $l =~ s/(?<![A-Za-z0-9._%+\x80-\xff-])([A-Za-z0-9._%+\x80-\xff-]+\@[A-Za-z0-9.-]*[A-Za-z0-9])/exists $map_user{lc $1} ? $map_user{lc $1} : $1/ge }
      if (%map_user) { $l =~ s/(?<![A-Za-z0-9._\x80-\xff-])([A-Za-z0-9._\x80-\xff-]+)/mapu($1)/ge }
      # Nachlauf: der Hostname darf nirgends stehen bleiben, auch nicht innerhalb anderer Zeichenketten
      if ($re_host_long) { $l =~ s/($re_host_long)/$map_host{lc $1}/gi }   # 18.14: nur FQDNs oder lange Namen, sonst traefe ein kurzer Name jedes Vorkommen
      if ($re_emb) { $l =~ s/($re_emb)/$emb{lc $1}/gi }                    # 18.18: FQDN mit _ oder - statt Punkt
      for my $g (@regs) { my ($gdot,$gsep,$grl,$grt)=@$g; $l =~ s/$gdot/$grl.$grt/g; $l =~ s/$gsep/$grl . $1 . $grt/ge }   # 18.19: Name unter der Betreiber-Domain
      print $l }
    open(my $sf,">",$ENV{SECRETS}); print $sf $sec; close $sf' < "$1" > "$2" 2>/dev/null
  ANON_SECRETS=$(cat "$WORK/anon.secrets" 2>/dev/null)
  chmod 600 "$2" 2>/dev/null
}
# --- Reportdateien -------------------------------------------------------------
if [ "$NO_OUT" -eq 0 ]; then
  if [ -z "$OUTFILE" ]; then
    if [ "$MODE" = online ]; then mkdir -p "$REPORT_DIR" 2>/dev/null; chmod 700 "$REPORT_DIR" 2>/dev/null
      OUTFILE="$REPORT_DIR/ns_quickcheck_${HOST}_${TS}.txt"
    else OUTFILE="./ns_quickcheck_${HOST}_${TS}.txt"; fi
  fi
  # Laufsperre vor dem Anlegen der Reportdatei; Sondermodi ohne Report (--anon <datei>, --pin, --ki-bundle) sperren nicht
  if [ -z "$ANON_FILE" ] && [ -z "$PIN_PATH" ] && [ "$KI_BUNDLE" -eq 0 ]; then
    _lockd=$(dirname "$OUTFILE")
    if ! lock_take "$_lockd"; then
      _lsince=$(cat "$_lockd/ns_quickcheck.lock/since" 2>/dev/null); [ -n "$_lsince" ] || _lsince="?"
      echo "$(msg ERR_LOCK_ACTIVE "${LOCK_BUSY_PID:-?}" "$_lsince" "$_lockd/ns_quickcheck.lock" "${LOCK_MAX_MIN:-120}")" >&2; exit 4
    fi
  fi
  : > "$OUTFILE" 2>/dev/null || { echo "$(msg ERR_REPORT_NOT_WRITABLE "$OUTFILE")" >&2; NO_OUT=1; }
fi
JSONFILE="${OUTFILE%.txt}.json"
# letzter Quickcheck-JSON dieses Hosts (fuer Hit-Counter-Deltas)
PREV_JSON=""; PREV_TS=""
if [ "$MODE" = online ] && [ -d "$REPORT_DIR" ]; then
  PREV_JSON=$(ls -t "$REPORT_DIR"/ns_quickcheck_"${HOST}"_*.json 2>/dev/null | head -1)
  [ -n "$PREV_JSON" ] && PREV_TS=$(basename "$PREV_JSON" .json | sed "s/^ns_quickcheck_${HOST}_//")
fi

# --- Ausgabe -------------------------------------------------------------------
if [ -t 1 ]; then R=$(printf '\033[31m'); G=$(printf '\033[32m'); Y=$(printf '\033[33m'); O=$(printf '\033[38;5;208m'); T=$(printf '\033[36m'); B=$(printf '\033[1m'); N=$(printf '\033[0m')
else R=""; G=""; Y=""; B=""; N=""; fi
# out <text> [screen] [farbe]: Klartext in die Datei (ohne Pipe, ohne Fork); Bildschirm bei --full,
# screen=1 oder --no-out, dort mit Farbe. Kein Perl je Zeile mehr: die Pipe in einer Funktion innerhalb
# verschachtelter Schleifen hat /bin/sh auf 14.1 zum Absturz gebracht.
out() {
  if [ "$NO_OUT" -eq 0 ]; then printf '%s\n' "$1" >> "$OUTFILE"; fi
  if [ "$FULL" -eq 1 ] || [ "${2:-0}" -eq 1 ] || [ "$NO_OUT" -eq 1 ]; then
    case "${3:-}" in
      R) printf '%s%s%s\n' "$R" "$1" "$N" ;;
      Y) printf '%s%s%s\n' "$Y" "$1" "$N" ;;
      O) printf '%s%s%s\n' "${O:-$Y}" "$1" "$N" ;;
      T) printf '%s%s%s\n' "${T:-}" "$1" "$N" ;;
      G) printf '%s%s%s\n' "$G" "$1" "$N" ;;
      B) printf '%s%s%s\n' "$B" "$1" "$N" ;;
      *) printf '%s\n' "$1" ;;
    esac
  fi
}
hdr()  { out "" 1; out "== $1 ==" 1 B; }
red()  { out "$(tagf TAG_RED)$1" 1 R; }
yel()  { out "$(tagf TAG_YELLOW)$1" 1 Y; }
org()  { out "$(tagf TAG_ORANGE)$1" 1 O; }
tru()  { out "$(tagf TAG_TRUST)$1" 1 T; }
grn()  { out "$(tagf TAG_OK)$1" "${2:-0}" G; }
inf()  { out "$(tagf TAG_INFO)$(printf '%s' "$1" | tr -c '\11\12\40-\176' '.')" "${2:-0}"; }
# Detailzeilen (Logzeilen, Pfade): defanged, nicht druckbare Zeichen ersetzt, 200 Zeichen
show() {
  LM="${LINE_MAX:-400}" perl -ne 'chomp; s/[^\t\x20-\x7e]/./g; s/[;|&`\$<>]/_/g; s/http(s?):/hxxp$1:/gi; my $m=$ENV{LM}+0; print "          | ", ($m>0 ? substr($_,0,$m) : $_), "\n"' 2>/dev/null \
  | awk -v n="${DETAIL_MAX:-0}" -v m="$(msg_raw TRACE_DETAIL_MORE)" 'n==0 || NR<=n {print} END{if(n>0 && NR>n) { gsub(/%1/, NR-n, m); gsub(/%2/, n, m); print "          | " m }}' | while IFS= read -r l; do out "$l" "${2:-0}"; printf 'D\t%s\n' "${l#          | }" >> "$JFIND"; done
}
mtime_of() { perl -e '@s=stat($ARGV[0]); print $s[9] if @s' "$1" 2>/dev/null; }
fmtdate()  { perl -MPOSIX -e 'print strftime("%Y-%m-%d %H:%M", localtime($ARGV[0]))' "$1" 2>/dev/null; }
catlogs()  { for _f in "$@"; do [ -f "$_f" ] || continue; case "$_f" in *.gz) gzip -dc "$_f" 2>/dev/null ;; *) cat "$_f" 2>/dev/null ;; esac; done; }
# catns: Syslog-Familie (ns.log, nsvpn.log, messages, notice.log). nsprofmon_mgmt.pl-Zeilen (CPU-Momentaufnahmen mit den
# Kommandozeilen laufender Prozesse, darunter grep und perl des Quickcheck samt Suchmustern) werden abgezweigt, damit kein
# Check sich selbst findet; identische Zeilen aus mehreren Dateien (messages spiegelt ns.log) zaehlen einmal.
NSPROF_FILE="$WORK/nsprofmon.txt"; : > "$NSPROF_FILE"
catns() { if [ -n "${NSLOGS_CACHE:-}" ] && [ -s "$NSLOGS_CACHE" ] && [ "$*" = "$NSLOGS" ]; then cat "$NSLOGS_CACHE"; return; fi
  catlogs "$@" | awk -v pf="$NSPROF_FILE" '/nsprofmon_mgmt\.pl/ { print >> pf; next } !seen[$0]++' ; }
# Profiling (18.3): prof_mark <name> schreibt die Sekunden seit der letzten Marke
hms() { perl -MPOSIX -e 'print strftime("%H:%M:%S", localtime($ARGV[0]))' "$1" 2>/dev/null; }
PROF_T0=$(date +%s); PROF_LAST=$PROF_T0; PROF_LINE=""; PROF_JSON=""
prof_mark() { [ "${QC_PROFILE:-0}" = 1 ] || return 0; _pn=$(date +%s); _ps=$(hms "$PROF_LAST"); _pe=$(hms "$_pn")
  PROF_LINE="$PROF_LINE$1 $_ps-$_pe $((_pn - PROF_LAST))s; "; PROF_JSON="$PROF_JSON{\"block\": \"$1\", \"start\": \"$_ps\", \"end\": \"$_pe\", \"seconds\": $((_pn - PROF_LAST))},"
  printf 'profile: %-12s start %s  ende %s  dauer %ds\n' "$1" "$_ps" "$_pe" "$((_pn - PROF_LAST))" >&2; PROF_LAST=$_pn; }
prof_total() { [ "${QC_PROFILE:-0}" = 1 ] || return 0; _pn=$(date +%s); printf 'profile: %-12s start %s  ende %s  dauer %ds\n' gesamt "$(hms "$PROF_T0")" "$(hms "$_pn")" "$((_pn - PROF_T0))" >&2; }
# before_syslog <epoch> <sekunden>: Syslog-Zeilen aus STDIN, deren Kopfzeit in [epoch-sekunden, epoch] liegt; before_apache dito fuer Access-Log-Zeilen
before_syslog() { CE="$1" WIN="$2" perl -MTime::Local -ne 'my %M=(Jan=>0,Feb=>1,Mar=>2,Apr=>3,May=>4,Jun=>5,Jul=>6,Aug=>7,Sep=>8,Oct=>9,Nov=>10,Dec=>11); my $cy=(localtime)[5]+1900; if (/^([A-Z][a-z][a-z]) +(\d+) (\d\d):(\d\d):(\d\d)/) { my $e=timelocal($5,$4,$3,$2,$M{$1},$cy); print if $e >= $ENV{CE}-$ENV{WIN} && $e <= $ENV{CE} }'; }
before_apache() { CE="$1" WIN="$2" perl -MTime::Local -ne 'my %M=(Jan=>0,Feb=>1,Mar=>2,Apr=>3,May=>4,Jun=>5,Jul=>6,Aug=>7,Sep=>8,Oct=>9,Nov=>10,Dec=>11); if (m{\[(\d+)/([A-Z][a-z][a-z])/(\d\d\d\d):(\d\d):(\d\d):(\d\d)}) { my $e=timelocal($6,$5,$4,$1,$M{$2},$3); print if $e >= $ENV{CE}-$ENV{WIN} && $e <= $ENV{CE} }'; }
# die zwei juengsten Dateien eines Musters, unabhaengig vom Alter (fuer das KI-Bundle)
logs_in_window_all() { ls -t "$LOGDIR"/$1 2>/dev/null | head -2; }
cg()  { grep -iE -e "$1" "$NSCONF" 2>/dev/null; }
# 18.20: OWN_DOMAINS pruefen: Kleinschreibung, mindestens zwei Labels, keine reine Endung (de, com, co.uk), keine Adresse
OWN_OK=""; OWN_BAD=""
for _od in $(printf '%s' "${OWN_DOMAINS:-}" | tr 'A-Z,;' 'a-z  '); do _od=$(printf '%s' "$_od" | sed 's/^[.]*//; s/[.]*$//')
  [ -n "$_od" ] || continue
  if printf '%s' "$_od" | grep -qE '^[a-z0-9-]+([.][a-z0-9-]+)+$' && ! printf '%s' "$_od" | grep -qE '^[0-9.]+$' && ! printf '%s' "$_od" | grep -qE '^(co|com|org|net|gov|ac|edu)[.][a-z][a-z]$'; then OWN_OK="$OWN_OK $_od"; else OWN_BAD="$OWN_BAD $_od"; fi
done
if [ -n "$ANON_FILE" ]; then
  [ -r "$ANON_FILE" ] || { echo "$(msg ERR_ANON_FILE_UNREADABLE "$ANON_FILE")" >&2; exit 3; }
  if [ ! -f "$ANON_FILE" ]; then cat "$ANON_FILE" > "$WORK/anon_pipe.txt"; ANON_FILE="$WORK/anon_pipe.txt"; fi   # Pipe oder /dev/stdin: einmal lesbar, daher erst in eine Datei
  anon_map_build; anon_apply "$ANON_FILE" /dev/stdout file
  echo "$(msg ERR_ANON_SUMMARY "$(wc -l < "$ANON_MAP" | tr -d ' ')" "${ANON_SECRETS:-0}")" >&2; exit 0
fi

cgc() { grep -icE -e "$1" "$NSCONF" 2>/dev/null; }
state_or() { _n="$1"; shift; if [ "$MODE" = offline ]; then cat "$STATE/$_n.txt" 2>/dev/null; else "$@" 2>/dev/null; fi; }
# JSON-Befundlisten (eine Zeile je Befund, defanged, ohne Farben)
JRED="$WORK/red.txt"; JYEL="$WORK/yel.txt"; JFIND="$WORK/findings.tsv"; JIPS="$WORK/ips.tsv"; : > "$JRED"; : > "$JYEL"; : > "$JFIND"; : > "$JIPS"
# ip_note <kategorie> <adresse> [anzahl] [quelle] [konten] [konten_ok] [fehl_ohne_konto] [grund] [konto_adressen] [konten_norm]:
# beobachtete fremde Adresse fuer die Adressliste; eigene und private Adressen nicht. grund, konto_adressen, konten_norm seit 18.24.
ip_note() { case "$2" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|127.*|0.*|169.254.*) return ;; esac
  _ti=$(trusted_info "$2" 2>/dev/null)
  if [ -n "$_ti" ]; then printf 'trusted_%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "${3:-1}" "${4:-} (trusted$( [ -n "${_ti#*|}" ] && echo "$(msg TRUST_UNTIL_FRAG "${_ti#*|}"): ${_ti%%|*})")" "$(blocked_info "$2")" "${5:-}" "${6:-}" "${7:-}" "${8:-}" "${9:-}" "${10:-}" >> "$JIPS"; trust_event "$2" "$1: ${3:-1} (${4:-})"
  else printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "${3:-1}" "${4:-}" "$(blocked_info "$2")" "${5:-}" "${6:-}" "${7:-}" "${8:-}" "${9:-}" "${10:-}" >> "$JIPS"; fi; }
# aaa_counts <ip>: "konten<TAB>konten_ok<TAB>fehl_ohne_konto<TAB>konten_norm" aus aaa_cnt.tsv. Bis 18.23 aus aaa_ip.txt und damit nur fuer
# Adressen ueber den Adress-Schwellen; seit 18.24 fuer jede Adresse mit AAA-Ereignis (gleiche Zaehlweise), leer nur ohne AAA-Auswertung.
# konten_norm zaehlt die Konten ohne das Suffix @domain (user und user@domain sind dort ein Konto); konten bleibt wie seit 18.16.
aaa_counts() { awk -F'\t' -v ip="$1" '$1==ip { print $2 "\t" $3 "\t" $4 "\t" $5; exit }' "$WORK/aaa_cnt.tsv" 2>/dev/null; }
# ip_note_aaa <kategorie> <adresse> <anzahl> <quelle> [grund] [konto_adressen]
ip_note_aaa() { _ac=$(aaa_counts "$2"); ip_note "$1" "$2" "$3" "$4" "$(printf '%s' "$_ac" | cut -f1)" "$(printf '%s' "$_ac" | cut -f2)" "$(printf '%s' "$_ac" | cut -f3)" "${5:-}" "${6:-}" "$(printf '%s' "$_ac" | cut -f4)"; }
# Sperrlisten: Datei des Betreibers (ns_quickcheck.blocked_ips neben dem Script oder --blocked <pfad>) und seit 18.24 die Liste des
# Sperr-Scripts (QUICKCHECK_BLOCK_LIST), beide im Format adresse_oder_netz ; seit ; Bemerkung (Tab als Trenner weiter erlaubt); dazu
# ACLs der Appliance. Tabelle intern: adresse TAB bemerkung TAB seit TAB leer TAB quelle (op, qcb, acl) TAB uhrzeit. Seit 18.25 darf
# das Feld seit eine Uhrzeit tragen (JJJJ-MM-TT HH:MM, Ortszeit der Appliance); Spalte 3 bleibt das Datum. Ein Sperrzeitpunkt in der
# Zukunft ist ungueltig, die Zeile wird uebergangen. Der Quickcheck liest die Liste des Sperr-Scripts nur als Sperrliste; er ruft es nicht auf und liest sonst nichts davon.
BLOCKED_TAB="$WORK/blocked.tsv"; : > "$BLOCKED_TAB"
_btoday=$(perl -e '@t=localtime($ARGV[0]); printf "%04d-%02d-%02d", $t[5]+1900, $t[4]+1, $t[3]' "$NOW")
_bnow=$(perl -e '@t=localtime($ARGV[0]); printf "%04d-%02d-%02d %02d:%02d", $t[5]+1900, $t[4]+1, $t[3], $t[2], $t[1]' "$NOW")
# blocked_read <datei> <kuerzel>: Sperrliste in die Tabelle; blocked.<kuerzel>.info = ungueltig TAB ohne_datum TAB zeilen_ohne_datum TAB zukunft TAB gelesen
blocked_read() {
  awk -v today="$_btoday" -v now="$_bnow" -v src="$2" 'BEGIN { bad=""; nodate=0; fut=""; ok=0 } /^#/ || /^[[:space:]]*$/ { next }
    { line=$0; if (index(line, ";")) { gsub(/\t/, " ", line); n=split(line, f, ";") } else n=split(line, f, "\t")
      for (i=1;i<=n;i++) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", f[i]) }
      a=f[1]; sub(/\/.*/, "", a); if (n < 1 || a !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { bad = bad NR " "; next }
      seit=f[2]; zeit=""; bem=f[3]; for (i=4;i<=n;i++) bem = bem ";" f[i]
      if (seit ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][ T][0-2][0-9]:[0-5][0-9](:[0-5][0-9])?$/) { zeit=substr(seit, 12, 5); seit=substr(seit, 1, 10) }
      if (seit ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ && (seit > today || (zeit != "" && (seit " " zeit) > now))) { fut = fut NR " "; next }
      if (seit !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) { if (seit != "" && seit !~ /^[0-9-]*$/) { bem = seit (bem != "" ? ", " bem : "") } nodate++; if (nodate <= 20) ndl = ndl NR " "; seit="" }
      ok++; print f[1] "\t" bem "\t" seit "\t\t" src "\t" zeit > "/dev/stdout" }
    END { printf "%s\t%d\t%s\t%s\t%d\n", bad, nodate, ndl, fut, ok > "/dev/stderr" }' "$1" >> "$BLOCKED_TAB" 2>"$WORK/blocked.$2.info"; }
blocked_field() { cut -f"$2" "$WORK/blocked.$1.info" 2>/dev/null | sed 's/ $//'; }
[ -n "$BLOCKED_FILE" ] || BLOCKED_FILE="$SELFDIR/ns_quickcheck.blocked_ips"; BLOCKED_NAME=$(basename "$BLOCKED_FILE"); crlf_clean BLOCKED_FILE
BLOCKED_BAD=""; BLOCKED_NODATE=0; BLOCKED_NODATE_LINES=""; BLOCKED_FUTURE=""
if [ -r "$BLOCKED_FILE" ]; then
  if perl -e '@s=stat($ARGV[0]) or exit 1; exit(($s[2] & 022) ? 1 : 0)' "$BLOCKED_FILE"; then
    blocked_read "$BLOCKED_FILE" op
    BLOCKED_BAD=$(blocked_field op 1); BLOCKED_NODATE=$(blocked_field op 2); BLOCKED_NODATE_LINES=$(blocked_field op 3); BLOCKED_FUTURE=$(blocked_field op 4)
    BLOCKED_PRESENT=1
  else echo "$(msg ERR_BLOCKED_WRITABLE "$BLOCKED_FILE")" >&2; fi
fi
# Liste des Sperr-Scripts: QCB_STATE = off (Parameter leer), missing (Datei fehlt), ignored (Rechte), sonst Zahl der gelesenen Zeilen
QCB_LIST="${QUICKCHECK_BLOCK_LIST:-}"; QCB_STATE=off; QCB_NAME=""; QCB_BAD=""; QCB_NODATE=0; QCB_NODATE_LINES=""; QCB_FUTURE=""
if [ -n "$QCB_LIST" ]; then
  QCB_STATE=missing; QCB_NAME=$(basename "$QCB_LIST"); crlf_clean QCB_LIST
  if [ -f "$QCB_LIST" ] && [ -r "$QCB_LIST" ]; then
    if perl -e '@s=stat($ARGV[0]) or exit 1; exit(($s[2] & 022) ? 1 : 0)' "$QCB_LIST"; then
      blocked_read "$QCB_LIST" qcb
      QCB_BAD=$(blocked_field qcb 1); QCB_NODATE=$(blocked_field qcb 2); QCB_NODATE_LINES=$(blocked_field qcb 3); QCB_FUTURE=$(blocked_field qcb 4); QCB_STATE=$(blocked_field qcb 5)
      case "$QCB_STATE" in ''|*[!0-9]*) QCB_STATE=0 ;; esac; BLOCKED_PRESENT=1
    else echo "$(msg ERR_BLOCKED_WRITABLE "$QUICKCHECK_BLOCK_LIST")" >&2; QCB_STATE=ignored; fi
  fi
fi
# Eintraege ohne Sperrdatum ueber beide Dateien: Text fuer Kopf und Befund; mit Dateinamen, sobald die zweite Liste beteiligt ist
BLOCKED_NODATE_ALL=$(( ${BLOCKED_NODATE:-0} + ${QCB_NODATE:-0} )); BLOCKED_NODATE_TXT="$BLOCKED_NODATE_LINES"
if [ "${QCB_NODATE:-0}" -gt 0 ]; then
  BLOCKED_NODATE_TXT="$QCB_NAME: $QCB_NODATE_LINES"; [ "${BLOCKED_NODATE:-0}" -gt 0 ] && BLOCKED_NODATE_TXT="$BLOCKED_NAME: $BLOCKED_NODATE_LINES; $BLOCKED_NODATE_TXT"
fi
_ndshown=0; [ "${BLOCKED_NODATE:-0}" -gt 20 ] && _ndshown=20 || _ndshown=${BLOCKED_NODATE:-0}
if [ "${QCB_NODATE:-0}" -gt 20 ]; then _ndshown=$((_ndshown + 20)); else _ndshown=$((_ndshown + ${QCB_NODATE:-0})); fi
BLOCKED_NODATE_MORE=$((BLOCKED_NODATE_ALL - _ndshown))
# ACLs der Appliance (DENY mit srcIP) gelten als Sperre "netscaler" ohne Datum: markiert, aber nicht abgedeckt
cg '^add ns (simpleacl|acl6?|acl) ' | grep -i ' DENY' | grep -oE -- '-srcIP(6)? (= )?[0-9.]+(-[0-9.]+)?' | awk '{ v=$NF; sub(/-.*/, "", v); if (v ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print v "\tnetscaler\t\t\tacl\t" }' | sort -u >> "$BLOCKED_TAB"
# Juengstes Sperrdatum gilt (18.24): Tabelle nach Datum und Uhrzeit absteigend, undatierte Zeilen zuletzt; bei gleichem Datum bleibt die Reihenfolge
# Betreiber, Sperr-Script, ACL. Alle Abfragen nehmen den ersten Treffer, also die Zeile mit dem juengsten Datum.
sort -s -t"$(printf '\t')" -k3,3r -k6,6r "$BLOCKED_TAB" > "$WORK/blocked.sorted" && mv "$WORK/blocked.sorted" "$BLOCKED_TAB"
BLOCKED_N=$(grep -c . "$BLOCKED_TAB"); BLOCKED_PRESENT=${BLOCKED_PRESENT:-0}
# Vertrauensliste des Betreibers: ns_quickcheck.trusted_ips neben dem Script oder --trusted <pfad>; Format adresse_oder_netz ; bis ; Bemerkung
[ -n "$TRUSTED_FILE" ] || TRUSTED_FILE="$SELFDIR/ns_quickcheck.trusted_ips"; crlf_clean TRUSTED_FILE; TRUSTED_TAB="$WORK/trusted.tsv"; : > "$TRUSTED_TAB"; TRUST_EVENTS="$WORK/trust_events.tsv"; : > "$TRUST_EVENTS"
TRUSTED_N=0; TRUSTED_EXPIRED=0; TRUSTED_BAD=""; TRUSTED_PRESENT=0; : > "$WORK/trusted_expired.tsv"
if [ -r "$TRUSTED_FILE" ]; then
  if perl -e '@s=stat($ARGV[0]) or exit 1; exit(($s[2] & 022) ? 1 : 0)' "$TRUSTED_FILE"; then
    TRUSTED_PRESENT=1; _today=$(date +%Y-%m-%d)
    awk -v today="$_today" 'BEGIN { bad=""; expd=0 } /^#/ || /^[[:space:]]*$/ { next }
      { line=$0; if (index(line, ";")) { gsub(/\t/, " ", line); n=split(line, f, ";") } else n=split(line, f, "\t")
        for (i=1;i<=n;i++) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", f[i]) }
        a=f[1]; sub(/\/.*/, "", a); if (n < 1 || a !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { bad = bad NR " "; next }
        bis=f[2]; bem=f[3]; for (i=4;i<=n;i++) bem = bem ";" f[i]
        if (bis !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) { if (bis != "" && bis !~ /^[0-9-]*$/) { bem = bis (bem != "" ? ", " bem : "") } bis="" }
        if (bis != "" && bis < today) { expd++; print f[1] "\t" bem "\t" bis > expfile; next }
        print f[1] "\t" bem "\t" bis > "/dev/stdout" }
      END { printf "%s\t%d\n", bad, expd > "/dev/stderr" }' expfile="$WORK/trusted_expired.tsv" "$TRUSTED_FILE" >> "$TRUSTED_TAB" 2>"$WORK/trusted.info"
    TRUSTED_BAD=$(cut -f1 "$WORK/trusted.info" | sed 's/ $//'); TRUSTED_EXPIRED=$(cut -f2 "$WORK/trusted.info")
  else echo "$(msg ERR_TRUSTED_WRITABLE "$TRUSTED_FILE")" >&2; fi
fi
TRUSTED_N=$(grep -c . "$TRUSTED_TAB")
# trusted_info <ip>: "bemerkung|bis" oder leer; Netze als a.b.c.d/n
trusted_info() {
  [ -s "$TRUSTED_TAB" ] || return 0
  awk -F'\t' -v ip="$1" 'function toint(a, p) { split(a, p, "."); return ((p[1]*256+p[2])*256+p[3])*256+p[4] }
    { n=$1; bits=32; if (index(n,"/")) { bits=substr(n,index(n,"/")+1); n=substr(n,1,index(n,"/")-1) }
      if (n !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) next
      if (int(toint(ip)/2^(32-bits)) == int(toint(n)/2^(32-bits))) { printf "%s|%s", $2, $3; exit } }' "$TRUSTED_TAB"
}
is_trusted_ip() { [ -n "$(trusted_info "$1")" ]; }
# trusted_expired_info <ip>: Ablaufdatum, wenn die Adresse in trusted_ips steht, der Eintrag aber abgelaufen ist (Hinweis, keine Bewertung)
trusted_expired_info() {
  [ -s "$WORK/trusted_expired.tsv" ] || return 0
  awk -F'\t' -v ip="$1" 'function toint(a, p) { split(a, p, "."); return ((p[1]*256+p[2])*256+p[3])*256+p[4] }
    { n=$1; bits=32; if (index(n,"/")) { bits=substr(n,index(n,"/")+1); n=substr(n,1,index(n,"/")-1) }
      if (n !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) next
      if (int(toint(ip)/2^(32-bits)) == int(toint(n)/2^(32-bits))) { printf "%s", $3; exit } }' "$WORK/trusted_expired.tsv"
}
expired_tag() { _te=$(trusted_expired_info "$1"); [ -n "$_te" ] && msg TRUST_EXPIRED_TAG_FRAG "$_te"; }
# trusted_tag <ip>: Zusatz fuer Wirkungs-Befunde (Rot bleibt Rot); [Bemerkung: ...] entfernt die Anonymisierung
trusted_tag() { _ti=$(trusted_info "$1"); [ -n "$_ti" ] || return 0; _tb=$(echo "$_ti" | cut -d'|' -f2); _tm=$(echo "$_ti" | cut -d'|' -f1); msg TRUST_TAG_FRAG "$( if [ -n "$_tb" ]; then msg TRUST_UNTIL_FRAG "$_tb"; else msg TRUST_UNLIMITED_FRAG; fi )" "$( [ -n "$_tm" ] && msg TRUST_NOTE_FRAG "$_tm" )"; }
# trust_event <ip> <text>: was eine vertraute Adresse im Fenster getan hat, fuer den [TRUST]-Block
trust_event() { printf '%s\t%s\n' "$1" "$2" >> "$TRUST_EVENTS"; }
# blocked_info <ip>: "wo|seit|ticket" oder leer; Netze als a.b.c.d/n
blocked_info() {
  [ -s "$BLOCKED_TAB" ] || return 0
  awk -F'\t' -v ip="$1" 'function toint(a, p) { split(a, p, "."); return ((p[1]*256+p[2])*256+p[3])*256+p[4] }
    { n=$1; bits=32; if (index(n,"/")) { bits=substr(n,index(n,"/")+1); n=substr(n,1,index(n,"/")-1) }
      if (n !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) next
      mask = (bits==0) ? 0 : int(2^32 - 2^(32-bits)); if (int(toint(ip)/2^(32-bits)) == int(toint(n)/2^(32-bits))) { printf "%s|%s|%s", $2, $3, $4; exit } }' "$BLOCKED_TAB"
}
# blocked_covers <ip> <datum YYYY-MM-DD der Beobachtung>: 0 = gesperrt und Beobachtung vor dem Sperrdatum (abgedeckt), 1 sonst
blocked_covers() { _bi=$(blocked_info "$1"); [ -n "$_bi" ] || return 1; _since=$(echo "$_bi" | cut -d'|' -f2)
  case "$_since" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) [ "$(echo "$2" | tr -d -)" -lt "$(echo "$_since" | tr -d -)" ] && return 0 ;; esac; return 1; }
# Datum einer Syslog-Zeile ("Oct 19 ...") oder Access-Log-Zeile ("[19/Oct/2026:...]") als YYYY-MM-DD; Syslog ohne Jahr: aktuelles Jahr, Monat in der Zukunft = Vorjahr
# log_date_first: erste Zeile mit lesbarem Datum aus stdin (18.8; Dateikoepfe und zerrissene erste Zeilen ueberspringen)
log_date_first() { perl -e 'my %m=(Jan=>1,Feb=>2,Mar=>3,Apr=>4,May=>5,Jun=>6,Jul=>7,Aug=>8,Sep=>9,Oct=>10,Nov=>11,Dec=>12);
  my @t=localtime; my ($cy,$cm)=($t[5]+1900,$t[4]+1);
  while (my $l=<STDIN>) {
    if ($l =~ /\[(\d\d?)\/([A-Z][a-z][a-z])\/(\d\d\d\d)/ && $m{$2}) { printf "%04d-%02d-%02d\n", $3, $m{$2}, $1; exit }
    if ($l =~ /^([A-Z][a-z][a-z]) +(\d\d?) / && $m{$1}) { my $y=$cy; $y-- if $m{$1} > $cm; printf "%04d-%02d-%02d\n", $y, $m{$1}, $2; exit }
    if ($l =~ /^\[[A-Z][a-z][a-z] ([A-Z][a-z][a-z]) +(\d\d?) [\d:.]+ (\d\d\d\d)\]/ && $m{$1}) { printf "%04d-%02d-%02d\n", $3, $m{$1}, $2; exit } } '; }
log_date() { printf '%s\n' "$1" | perl -e 'my %m=(Jan=>1,Feb=>2,Mar=>3,Apr=>4,May=>5,Jun=>6,Jul=>7,Aug=>8,Sep=>9,Oct=>10,Nov=>11,Dec=>12);
  my @t=localtime; my ($cy,$cm)=($t[5]+1900,$t[4]+1); my $l=<STDIN>; $l="" unless defined $l;
  if ($l =~ /\[(\d\d?)\/([A-Z][a-z][a-z])\/(\d\d\d\d)/ && $m{$2}) { printf "%04d-%02d-%02d\n", $3, $m{$2}, $1; exit }
  if ($l =~ /^([A-Z][a-z][a-z]) +(\d\d?) / && $m{$1}) { my $y=$cy; $y-- if $m{$1} > $cm; printf "%04d-%02d-%02d\n", $y, $m{$1}, $2; exit }
  if ($l =~ /^\[[A-Z][a-z][a-z] ([A-Z][a-z][a-z]) +(\d\d?) [\d:.]+ (\d\d\d\d)\]/ && $m{$1}) { printf "%04d-%02d-%02d\n", $3, $m{$1}, $2; exit }
  print "\n"'; }
blocked_tag() { _bi=$(blocked_info "$1"); [ -n "$_bi" ] || { expired_tag "$1"; return 0; }; _w=$(echo "$_bi" | cut -d'|' -f1); _s=$(echo "$_bi" | cut -d'|' -f2)
  _wn=$( [ -n "$_w" ] && msg TRUST_NOTE_FRAG "$_w" ); if [ -n "$_s" ]; then msg TRACE_BLOCKED_TAG_FRAG "$_s" "$_wn"; else msg TRACE_BLOCKED_TAG_NODATE_FRAG "$_wn"; fi; expired_tag "$1"; }
RED_COUNT=0; YEL_COUNT=0; ORG_COUNT=0; BLOCKED_SEEN=0
COMPROMISE=0; VULN=0; VULN9=0; VULN63=0; VULN96=0; NCRASH=0; EOL=0; ISN_OPEN=0; TRACES=0; MITIG_OK=0; SAML=0; SAVE_MISSING=0; UNSAVED=0
last_code() { cat "$WORK/msg.last" 2>/dev/null; }
flag_red() { _fc=$(last_code); red "$1"; RED_COUNT=$((RED_COUNT + 1)); printf '%s\n' "$1" >> "$JRED"; printf 'R\t%s\t%s\n' "$_fc" "$1" >> "$JFIND"; }
flag_red_text() { red "$1"; RED_COUNT=$((RED_COUNT + 1)); }   # Rot im Report und im Zaehler, JSON-Objekt kommt von anderer Stelle (18.11)
flag_yel() { _fc=$(last_code); yel "$1"; YEL_COUNT=$((YEL_COUNT + 1)); printf '%s\n' "$1" >> "$JYEL"; printf 'Y\t%s\t%s\n' "$_fc" "$1" >> "$JFIND"; }
flag_org() { _fc=$(last_code); org "$1"; ORG_COUNT=$((ORG_COUNT + 1)); printf 'O\t%s\t%s\n' "$_fc" "$1" >> "$JFIND"; }
TRUST_COUNT=0
flag_tru() { _fc=$(last_code); if [ "${TRUST_LEVEL:-trust}" = yellow ]; then flag_yel "$1"; else tru "$1"; printf 'T\t%s\t%s\n' "$_fc" "$1" >> "$JFIND"; fi; TRUST_COUNT=$((TRUST_COUNT + 1)); }

# --- CLI-Ebene (wie ns_snapshot V5) --------------------------------------------
CLI_MODE=none; CLI_REASON=""; CLI_PW=""
detect_cli() {
  [ "$MODE" = online ] || { CLI_REASON="offline"; return; }
  [ "$DO_CLI" -eq 1 ] || { CLI_REASON="$(msg HDR_CLI_REASON_NO_CLI)"; return; }
  if [ -z "$CLI_USER" ]; then
    if [ -x /netscaler/cli_script.sh ] && /netscaler/cli_script.sh "show ns version" 2>/dev/null | grep -qi 'NetScaler'; then CLI_MODE=script; return; fi
    CLI_REASON="$(msg HDR_CLI_REASON_NO_USER)"; return; fi
  [ -x /netscaler/nscli ] || { CLI_REASON="$(msg HDR_CLI_REASON_NO_NSCLI)"; return; }
  [ -f "$CLI_SECRET_FILE" ] || { CLI_REASON="$(msg HDR_CLI_REASON_NO_SECRET)"; return; }
  perl -e '@s=stat($ARGV[0]) or exit 1; exit(($s[4]==0 && !($s[2] & 077)) ? 0 : 1)' "$CLI_SECRET_FILE" || { CLI_REASON="$(msg HDR_CLI_REASON_SECRET_PERMS)"; return; }
  CLI_PW=$(head -n 1 "$CLI_SECRET_FILE" | tr -d '\r\n'); [ -n "$CLI_PW" ] || { CLI_REASON="$(msg HDR_CLI_REASON_SECRET_EMPTY)"; return; }
  case "${CLI_TARGET:-}" in ""|*%*) CLI_REASON="$(msg HDR_CLI_REASON_TARGET)"; CLI_PW=""; return ;; esac
  CLI_MODE=nscli
  # 18.13: angemeldetes Konto per whoami pruefen; ein anderer Name als CLI_USER laesst die CLI-Ebene aus und steht im Kopf
  _who=$(cli "whoami" 2>/dev/null | grep -oE 'UserName: *"?[^" ]+' | sed 's/UserName: *"\{0,1\}//')
  if [ "$_who" != "$CLI_USER" ]; then CLI_REASON="$(msg HDR_CLI_REASON_WHOAMI "${_who:-?}" "$CLI_USER")"; CLI_MODE=none; CLI_PW=""; return; fi
}
# cli <befehl>: Ausgabe auf stdout, mit Timeout; rc 0/1 vom Befehl, 124 bei Timeout
cli() {
  _o="$WORK/cli.out"; _e="$WORK/cli.err"
  case "$CLI_MODE" in
    script) /netscaler/cli_script.sh "$1" > "$_o" 2> "$_e" & ;;
    nscli)  /netscaler/nscli -s -U "$CLI_TARGET:$CLI_USER:$CLI_PW" "$1" > "$_o" 2> "$_e" & ;;
    *) return 1 ;;
  esac
  _pid=$!; _w=0
  while kill -0 "$_pid" 2>/dev/null; do
    [ "$_w" -ge "$CLI_TIMEOUT" ] && { kill "$_pid" 2>/dev/null; sleep 1; kill -9 "$_pid" 2>/dev/null; cat "$_o"; return 124; }
    sleep 1; _w=$((_w + 1))
  done
  wait "$_pid" 2>/dev/null; _rc=$?; cat "$_o"; return $_rc
}
# cli_stat_info <befehl> <text>: rc=1 mit "No such"/"does not exist" ist Info, keine Stoerung
cli_missing() { grep -qiE 'no such|does not exist|not found|not configured|ERROR: Resource' "$WORK/cli.out" 2>/dev/null; }
detect_cli

# --- --ki-bundle: anonymisiertes Material fuer die KI-gestuetzte Regelpflege ---
if [ "$KI_BUNDLE" -eq 1 ]; then
  BDIR="${REPORT_DIR}"; [ "$MODE" = offline ] && BDIR="."
  mkdir -p "$BDIR" 2>/dev/null; chmod 700 "$BDIR" 2>/dev/null
  BFILE="$BDIR/ki_bundle_${HOST}_${TS}.txt"; BTMP="$WORK/bundle.txt"
  if [ "$MODE" = online ]; then FQDN=$(hostname 2>/dev/null); else FQDN=$(awk -F'\t' '$1=="hostname_full"{print $2}' "$META" 2>/dev/null); fi
  SHORT="$HOST"; [ "$FQDN" = "$SHORT" ] && FQDN=""
  [ -n "$SHORT" ] || { echo "$(msg ERR_KIB_NO_HOSTNAME)" >&2; exit 3; }
  HAIP=$(cg '^add HA node ' | awk '{print $5}' | tr '\n' '|' | sed 's/|$//')
  # Anonymisierung: Benutzernamen, IPv4/IPv6, Host, Session-IDs, Zertifikatsnamen
  # Anonymisierung nur fuer Logzeilen (Block 2). IPv6 nur, wenn :: oder ein Hex-Buchstabe enthalten ist,
  # damit Zeitstempel wie 2026:06:59:53 nicht ersetzt werden.
  anon() {
    SHORT="$SHORT" FQDN="$FQDN" perl -pe '
      s/username: <[^>]*>/username: <USER>/g;
      s/\b(ADM_User|User_name|user_name|Username|User)(=|:\s*)([^\s,"]+)/$1$2USER/g;
      s/\b(User)(\s+)(\S+)(?=\s+-)/$1$2USER/g;
      s/\b(\d{1,3}\.){3}\d{1,3}\b/IP.IP.IP.IP/g;
      s/(?<![\w:])((?:[0-9a-fA-F]{1,4}:){1,7}:?(?:[0-9a-fA-F]{1,4})?)(?![\w:])/ ($1 =~ m{::} or $1 =~ m{[a-fA-F]}) ? "IP6" : $1 /ge;
      s/SessionId[=: ]+[^ ,]+/SessionId=SESSION/g; s/Vserver \S+/Vserver VSERVER/g;
      if (length $ENV{FQDN}) { s/\Q$ENV{FQDN}\E/HOST/g } s/\Q$ENV{SHORT}\E/HOST/g;
    '
  }
  # Zeilen, die NICHT in das Bundle duerfen: Angriffsmuster, kurze Passwoerter (Testkonten), Admin-Logins mit Fehlern
  clean_only() { grep -avE "$TRIGGER_RE|$OBFUSC_RE|[;|&\`]([[:space:]]|%20)*($CMD_NAMES)|pwdlen [0-7],|Failure|failed|denied"; }
  {
    echo "$(msg KIB_BLOCK1_HEAD)"
    echo "$(msg KIB_BLOCK1_NOTE)"
    if [ -n "$CLI_USER" ]; then grep -vE '^ALLOWED_SYSTEM_USERS=' "$RULES_FILE" | grep -vF -- "$CLI_USER"; else grep -vE '^ALLOWED_SYSTEM_USERS=' "$RULES_FILE"; fi
    echo; echo "$(msg KIB_BLOCK2_HEAD)"
    echo "$(msg KIB_B2_NSLOG_LOGONS)"
    catlogs $(logs_in_window_all 'ns.log*') | grep -a 'AAA LOGIN REQ' | clean_only | tail -3 | anon
    echo "$(msg KIB_B2_HTTPACCESS_LOGONS)"
    catlogs $(logs_in_window_all 'httpaccess*') | grep -aE "\"(POST|GET) [^\"]*($LOGIN_PATH_RE)" | grep -aE '" (200|302) ' | clean_only | tail -3 | anon
    echo "$(msg KIB_B2_NSLOG_ADMIN_CMD)"
    catlogs $(logs_in_window_all 'ns.log*') | grep -a 'CMD_EXECUTED' | grep -a 'Status "Success"' | tail -1 | anon
    echo "$(msg KIB_B2_NSLOG_NSAAAD_OK)"
    catlogs $(logs_in_window_all 'ns.log*') | grep -a 'nsaaad' | grep -avE 'exited|signal|LOGIN REQ' | clean_only | tail -1 | anon
    echo; echo "$(msg KIB_BLOCK3_HEAD)"
    echo "$(msg KIB_B3_BULLETIN_ID)"
    echo "$(msg KIB_B3_BULLETIN_TEXT)"
  } > "$BTMP" 2>/dev/null
  # Selbstpruefung auf Block 2 (Logzeilen): keine IP in Ziffernform, kein Hostname, kein Benutzername der Logs.
  # Block 1 (Regeldatei) enthaelt Angreifer-IPs und Kommandonamen absichtlich und wird nicht geprueft.
  sed -n '/^### BLOCK 2/,/^### BLOCK 3/p' "$BTMP" > "$WORK/b2.txt"
  LEAK=""
  grep -aqE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$WORK/b2.txt" && LEAK="$(msg KIB_LEAK_IP)"
  [ -n "$SHORT" ] && grep -aqF "$SHORT" "$WORK/b2.txt" && LEAK="${LEAK:+$LEAK, }$(msg KIB_LEAK_HOSTNAME)"
  [ -n "$HAIP" ] && grep -aqE "$HAIP" "$WORK/b2.txt" && LEAK="${LEAK:+$LEAK, }$(msg KIB_LEAK_HAPEER)"
  # Benutzernamen: nur plausible Namen (Payload-Zeilen enthalten keine Namen, sondern Kommandos)
  UNAMES=$(catlogs $(logs_in_window_all 'ns.log*') | grep -ao 'username: <[^>]*>' | sed 's/username: <//; s/>//' | grep -aE '^[A-Za-z0-9._@\\-]{3,64}$' | grep -vx USER | sort -u | head -500)
  for u in $UNAMES; do grep -aqF -- "$u" "$WORK/b2.txt" && { LEAK="${LEAK:+$LEAK, }$(msg KIB_LEAK_USERNAME)"; break; }; done
  if [ -n "$LEAK" ]; then
    echo "$(msg ERR_KIB_SELFCHECK_FAILED "$LEAK")" >&2
    grep -anE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$WORK/b2.txt" | head -3 | cut -c1-120 >&2
    exit 3
  fi
  mv "$BTMP" "$BFILE"; chmod 600 "$BFILE"
  echo "$(msg KIB_WRITTEN "$BFILE")"
  echo "$(msg KIB_COUNTS "$(grep -c '=' "$BFILE")" "$(grep -cvE '^#|^###|^$|=|<<<' "$BFILE")")"
  echo "$(msg KIB_SELFCHECK_OK)"
  echo "$(msg KIB_NO_CUSTOMER_DATA)"
  echo "$(msg KIB_DELETE_AFTER "$BFILE")"
  exit 0
fi

# --- Kopf ----------------------------------------------------------------------
out "$(msg HDR_RUN_LINE "$VERSION" "$HOST" "$MODE" "${HOURS}" "$RULES_VERSION" "$CLI_MODE" "${CLI_USER:+ ($CLI_USER${CFG_NOTE:+, $CFG_NOTE})}" "$(date '+%Y-%m-%d %H:%M:%S %Z')")" 1
[ "$MSG_LANG" != de ] && out "$(tagf TAG_INFO)$(msg HDR_LANG "$MSG_LANG" "$MSG_MISSING")" 1
[ -n "$CRLF_FIXED" ] && out "$(tagf TAG_INFO)$(msg HDR_CRLF_FIXED "$(echo $CRLF_FIXED)")" 1
[ -n "$OWN_OK" ] && out "$(tagf TAG_INFO)$(msg HDR_OWN_DOMAINS "$(echo $OWN_OK | wc -w | tr -d ' ')")" 1
[ -n "$OWN_BAD" ] && out "$(tagf TAG_WARN)$(msg HDR_OWN_DOMAINS_BAD "$(echo $OWN_BAD)")" 1
[ -n "$LOCK_STALE_PID" ] && out "$(tagf TAG_INFO)$(msg HDR_LOCK_STALE "$LOCK_STALE_PID" "${LOCK_MAX_MIN:-120}")" 1
[ "${CUSTOM_N:-0}" -gt 0 ] || [ "${CVE_CUSTOM_N:-0}" -gt 0 ] && out "$(tagf TAG_INFO)$(msg HDR_CUSTOM_LOADED "${CUSTOM_N:-0}" "${CVE_CUSTOM_N:-0}" "${CUSTOM_VERSION:-$(msg HDR_CUSTOM_NO_VERSION)}")" 1
[ "${CVE_CONFLICT_N:-0}" -gt 0 ] && out "$(tagf TAG_INFO)$(msg HDR_CVE_CONFLICT "${CVE_CONFLICT_N}" "$CVE_CONFLICTS")" 1
# Regelstand aelter als der Mindeststand des Scripts? (Stringvergleich ueber sort, Datum YYYY-MM-DD[x])
if [ "$RULES_VERSION" != "$RULES_MIN" ] && [ "$(printf '%s\n%s\n' "$RULES_VERSION" "$RULES_MIN" | sort | head -1)" = "$RULES_VERSION" ]; then
  out "$(tagf TAG_INFO)$(msg HDR_RULES_OLDER "$RULES_VERSION" "$RULES_MIN")" 1
fi
if [ "$TRUSTED_PRESENT" -eq 1 ]; then
  out "$(tagf TAG_INFO)$(msg HDR_TRUSTED_LIST "$TRUSTED_N" "$( [ "$TRUSTED_EXPIRED" -gt 0 ] && echo "$(msg HDR_TRUSTED_EXPIRED_FRAG "$TRUSTED_EXPIRED")")")" 1
  [ -n "$TRUSTED_BAD" ] && out "$(tagf TAG_WARN)$(msg HDR_TRUSTED_BAD_LINES "$TRUSTED_BAD")" 1
  cut -f1 "$TRUSTED_TAB" | while read -r _t; do _tb=$(echo "$_t" | sed 's#/.*##'); [ -n "$(blocked_info "$_tb")" ] && out "$(msg HDR_TRUSTED_AND_BLOCKED "$(tagf TAG_WARN)$_t")" 1; done
fi
[ -n "${SERVICE_USERS:-}" ] && out "$(tagf TAG_INFO)$(msg HDR_SERVICE_USERS_INFO "$(printf '%s' "$SERVICE_USERS" | tr ',;' '  ' | tr -s ' ' | tr -c '\40-\176' '.')")" 1
[ "$QCB_STATE" = ignored ] && out "$(tagf TAG_WARN)$(msg HDR_BLOCK_LIST_IGNORED "$QCB_NAME")" 1
if [ "${BLOCKED_PRESENT:-0}" -eq 1 ] || [ "${BLOCKED_N:-0}" -gt 0 ]; then
  out "$(tagf TAG_INFO)$(msg HDR_BLOCKED_LIST "$BLOCKED_N")" 1
  case "$QCB_STATE" in off|missing|ignored) ;; *) out "$(tagf TAG_INFO)$(msg HDR_BLOCK_LIST_INFO "$QCB_STATE" "$QCB_NAME")" 1 ;; esac
  [ "${BLOCKED_NODATE_ALL:-0}" -gt 0 ] && out "$(tagf TAG_WARN)$(msg HDR_BLOCKED_NODATE_WARN "${BLOCKED_NODATE_ALL}" "${BLOCKED_NODATE_TXT}" "$( [ "${BLOCKED_NODATE_MORE:-0}" -gt 0 ] && msg HDR_BLOCKED_NODATE_MORE_FRAG "${BLOCKED_NODATE_MORE}")")" 1
  [ -n "$BLOCKED_BAD" ] && out "$(tagf TAG_WARN)$(msg HDR_BLOCKED_BAD_LINES "${BLOCKED_BAD}")" 1
  [ -n "$QCB_BAD" ] && out "$(tagf TAG_WARN)$(msg HDR_BLOCK_LIST_BAD_LINES "$QCB_NAME" "${QCB_BAD}")" 1
  [ -n "$BLOCKED_FUTURE" ] && out "$(tagf TAG_WARN)$(msg HDR_BLOCKED_FUTURE_WARN "$BLOCKED_NAME" "${BLOCKED_FUTURE}")" 1
  [ -n "$QCB_FUTURE" ] && out "$(tagf TAG_WARN)$(msg HDR_BLOCKED_FUTURE_WARN "$QCB_NAME" "${QCB_FUTURE}")" 1
fi
[ "${IOC_INACTIVE:-0}" -gt 0 ] && out "$(tagf TAG_INFO)$(msg HDR_IOC_INACTIVE "$IOC_INACTIVE")" 1
[ "$MODE" = offline ] && out "$(msg HDR_OFFLINE_SOURCE "$ROOT")" 1
[ "$CLI_MODE" = none ] && [ "$MODE" = online ] && out "$(msg HDR_CLI_OFF "${CLI_REASON:-$(msg HDR_CLI_REASON_NONE)}")" 1
if [ "$WL_OK" -eq 1 ]; then out "$(msg HDR_WHITELIST_LOADED "$WHITELIST_FILE" "$(grep -cvE '^#|^[[:space:]]*$' "$WHITELIST_FILE")")" 1
  _wlbad=$(grep -E '^webfile:' "$WHITELIST_FILE" | sed 's/@sha256=.*//' | grep -vE '\$$|/$' | sed 's/^webfile://' | head -5 | tr '\n' ' ')
  [ -n "$_wlbad" ] && out "$(tagf TAG_WARN)$(msg HDR_WL_WEBFILE_UNANCHORED "$_wlbad")" 1
  _wldir=$(grep -E '^webfile:.*/$' "$WHITELIST_FILE" | grep -c .); [ "$_wldir" -gt 0 ] && out "$(tagf TAG_INFO)$(msg HDR_WL_DIR_RULES "$_wldir")" 1
  _wlcode=$(grep -E '^webfile:' "$WHITELIST_FILE" | grep -v '@sha256=' | grep -iE '\\?\.(js|php|pl|sh|cgi|py)\$$|plugins\\?\.xml\$$' | sed 's/^webfile://' | head -5 | tr '\n' ' ')
  [ -n "$_wlcode" ] && out "$(tagf TAG_WARN)$(msg HDR_WL_CODE_NO_PIN "$_wlcode")" 1
else out "$(msg HDR_WHITELIST_MISSING "$WHITELIST_FILE")" 1; fi

# =============================================================================
if [ -n "$PIN_PATH" ]; then
  _pp="$ROOT${PIN_PATH}"; [ -e "$_pp" ] || { echo "$(msg ERR_PIN_NOT_FOUND "$PIN_PATH")" >&2; exit 3; }
  echo "$(msg PIN_HEAD "$( [ "$PIN_ALL" -eq 1 ] && echo $(msg PIN_SCOPE_ALL) || echo $(msg PIN_SCOPE_CODE))" "$PIN_PATH" "$(date '+%Y-%m-%d %H:%M')" "$VERSION")"
  find "$_pp" -type f 2>/dev/null | { if [ "$PIN_ALL" -eq 1 ]; then cat; else grep -iE '\.(js|php|pl|sh|cgi|py)$|/plugins\.xml$'; fi; } | sort | while IFS= read -r _f; do
    _h=$(sha256 -q "$_f" 2>/dev/null || sha256sum "$_f" 2>/dev/null | cut -c1-64); _rel="${_f#$ROOT}"; _esc=$(printf '%s' "$_rel" | sed 's/[.]/\\./g')
    printf 'webfile:^%s$@sha256=%s\n' "$_esc" "$_h"; done
  rm -rf "$WORK" 2>/dev/null; exit 0
fi
prof_mark block0; hdr "$(msg HDR_BLOCK1)"
# =============================================================================
BOOTFILE=""; BOOT=""; BUILD=""; CONFBUILD=""
if [ "$MODE" = online ]; then
  BOOTFILE=$(sysctl -n kern.bootfile 2>/dev/null); BOOT=$(sysctl -n kern.boottime 2>/dev/null | sed -nE 's/.*\{ *sec = ([0-9]+),.*/\1/p')
else
  BOOTFILE=$(awk -F'\t' '$1=="bootfile"{print $2}' "$META" 2>/dev/null); BOOT=$(awk -F'\t' '$1=="boottime_epoch"{print $2}' "$META" 2>/dev/null)
  [ -n "$BOOTFILE" ] || BOOTFILE=$(grep -m1 'kern.bootfile' "$STATE/sysctl_boot.txt" 2>/dev/null | awk '{print $2}')
fi
BUILD=$(echo "$BOOTFILE" | sed -nE 's/.*ns-([0-9]+\.[0-9]+)-([0-9]+\.[0-9]+).*/\1-\2/p')
CONFBUILD=$(head -n 5 "$NSCONF" | sed -nE 's/^#NS([0-9]+\.[0-9]+) Build ([0-9]+\.[0-9]+).*/\1-\2/p' | head -1)
[ -n "$BUILD" ] || { BUILD="$CONFBUILD"; inf "$(msg BUILD_FROM_NSCONF)" 1; }
REL=${BUILD%%-*}; BLD=${BUILD#*-}; BMAJ=${BLD%%.*}; BMIN=${BLD#*.}
ge() { _m=${1%%.*}; _n=${1#*.}; [ "$BMAJ" -gt "$_m" ] 2>/dev/null || { [ "$BMAJ" -eq "$_m" ] 2>/dev/null && [ "$BMIN" -ge "$_n" ] 2>/dev/null; }; }
TRAIN="$REL"; [ "$BMAJ" = 37 ] && TRAIN="$REL-FIPS"
# CVE-Tabelle: Bulletin|CVE|Train|Fix|Bedingung|Text. Fallback aus FIX_* (Slot A = all, Slot B = SAML).
if [ -z "$CVE_TABLE" ]; then
  mk() { set -- $2; [ -n "$1" ] && echo "CTX697096::CVE-2026-88771::$3::$1::all::$(msg BUILD_FALLBACK_TEXT_RCE)"; [ -n "$2" ] && echo "CTX697174::CVE-2026-88779::$3::$2::conf:^add authentication saml(Action|IdPProfile)::$(msg BUILD_FALLBACK_TEXT_SAML)"; }
  mk x "$FIX_14_1" 14.1 > "$WORK/cvefb.txt" 2>/dev/null; mk x "$FIX_13_1" 13.1 >> "$WORK/cvefb.txt" 2>/dev/null
  mk x "$FIX_14_1_FIPS" 14.1-FIPS >> "$WORK/cvefb.txt" 2>/dev/null; mk x "$FIX_13_1_FIPS" 13.1-FIPS >> "$WORK/cvefb.txt" 2>/dev/null
  CVE_TABLE=$(cat "$WORK/cvefb.txt")
fi
for _e in ${EOL_RELEASES:-}; do [ "$REL" = "$_e" ] && EOL=1; done
TAB=$(printf '\t')
ROWS=$(echo "$CVE_TABLE" | grep -v '^[[:space:]]*$' | grep -v '^#' | sed "s/::/$TAB/g" | awk -F"$TAB" -v t="$TRAIN" '$3==t')
NROWS=$(echo "$ROWS" | grep -c .)
FIXMAX=""; OPEN=""; NOPEN=0; NCOND=0
if [ -z "$BUILD" ]; then flag_yel "$(msg BUILD_UNKNOWN_YEL)"; VULN=1
elif [ "$EOL" -eq 1 ]; then flag_red "$(msg BUILD_EOL_RED "$REL" "$BUILD")"; VULN=1
elif [ "$NROWS" -eq 0 ]; then flag_yel "$(msg BUILD_TRAIN_UNKNOWN_YEL "$TRAIN" "$RULES_VERSION" "$BUILD")"
else
  echo "$ROWS" > "$WORK/rows.txt"
  while IFS="$TAB" read -r ctx cve train fix cond text; do
    if [ "$fix" = pending ]; then echo "OPEN $cve $ctx $train-pending $text $(msg BUILD_CVE_PENDING_FRAG "$RULES_VERSION")"; echo "$cond" | grep -qi saml && echo "SAMLOPEN $cve"; continue; fi
    echo "$fix" | grep -qE '^[0-9]+\.[0-9]+$' || { echo "$(msg BUILD_CVE_FIX_INVALID_FRAG "SKIP" "$ctx $cve" "$fix")"; continue; }
    applies=1; condnote=""
    case "$cond" in
      all) ;;
      conf:*) cg "${cond#conf:}" >/dev/null 2>&1 || applies=0; condnote="$(msg BUILD_CVE_COND_FRAG "${cond#conf:}")" ;;
      tcpparam:*) ;;
      *) applies=0 ;;
    esac
    if ge "$fix"; then
      case "$cond" in tcpparam:*) p="${cond#tcpparam:}"; cg '^set ns tcpParam ' | grep -qiE -- "-$p" || echo "ISN $cve $ctx $p" ;; esac
      echo "OK $cve $ctx $train-$fix"
    elif [ "$applies" -eq 1 ]; then echo "OPEN $cve $ctx $train-$fix $text$condnote"; echo "$cond" | grep -qi saml && echo "SAMLOPEN $cve"
    else echo "NA $cve $ctx $train-$fix (Bedingung nicht konfiguriert)"; fi
  done < "$WORK/rows.txt" > "$WORK/cve.txt"
  NOPEN=$(grep -c '^OPEN' "$WORK/cve.txt"); NOK=$(grep -c '^OK' "$WORK/cve.txt"); NNA=$(grep -c '^NA' "$WORK/cve.txt")
  FIXMAX=$(echo "$ROWS" | awk -F"$TAB" '$4 != "pending" {print $4}' | sort -t. -k1,1n -k2,2n | tail -1)
  if [ "$NOPEN" -gt 0 ]; then
    VULN=1
    grep '^OPEN' "$WORK/cve.txt" > "$WORK/open.txt"
    # 18.11: Textreport-Zeile je CVE ohne eigenes JSON-Objekt (das kompakte Objekt BUILD_VULN_<CVE> folgt unten), sonst doppelt
    while read -r _ cve ctx fixb rest; do case "$fixb" in *-pending) flag_red_text "$(msg BUILD_VULN_NOFIX_RED "$BUILD" "$cve" "$ctx" "$rest")" ;; *) flag_red_text "$(msg BUILD_VULN_RED "$BUILD" "$cve" "$ctx" "$fixb" "$rest")" ;; esac; done < "$WORK/open.txt"
    grep -q '^SAMLOPEN ' "$WORK/cve.txt" && VULN9=1
    grep -q '^OPEN CVE-2026-1096[0-9]* CTX697263' "$WORK/cve.txt" && VULN63=1
    VULN96=0; grep -q '^OPEN CVE-2026-8877[0-9] CTX697096' "$WORK/cve.txt" && VULN96=1
    _trv=$(printf '%s' "$TRAIN" | tr '.-' '__'); eval "_rel=\${RELEASED_$_trv:-}"
    TARGET_BUILD="${_rel:-$FIXMAX}"
    if [ -n "$_rel" ] && [ "$_rel" != "$FIXMAX" ]; then inf "$(msg BUILD_TARGET_RELEASED "$TRAIN" "$_rel" "$FIXMAX")" 1; else inf "$(msg BUILD_TARGET "$TRAIN" "$FIXMAX")" 1; fi
  else
    _nc=$(echo "$ROWS" | grep -c '\[custom\]')
    _bx=$( [ "${_nc:-0}" -gt 0 ] && msg BUILD_FIX_SPLIT_FRAG "$((NOK - _nc))" "$_nc" || msg BUILD_FIX_RULES_FRAG ); _bn=$( [ "${NNA:-0}" -gt 0 ] && msg BUILD_FIX_NA_FRAG "$NNA" ); grn "$(msg BUILD_ALL_FIXED_OK "$BUILD" "$NOK" "$TRAIN" "$_bx" "$_bn")" 1
  fi
  grep '^SKIP' "$WORK/cve.txt" > "$WORK/skip.txt"; while read -r l; do flag_yel "$(msg BUILD_RULES_ROW_YEL "${l#SKIP }")"; done < "$WORK/skip.txt"
  grep '^ISN' "$WORK/cve.txt" | sed 's/^ISN //' > "$WORK/isn.txt"
fi
grep '^OPEN' "$WORK/cve.txt" 2>/dev/null | awk -v p="$(msg BUILD_VULN_JSON_PREFIX)" '{ sub(/^OPEN /, ""); print p " " $0 }' >> "$JRED"
grep '^OPEN' "$WORK/cve.txt" 2>/dev/null | awk -v p="$(msg BUILD_VULN_JSON_PREFIX)" '{ sub(/^OPEN /, ""); c=$1; gsub(/-/, "_", c); printf "R\tBUILD_VULN_%s\t%s\n", c, p " " $0 }' >> "$JFIND"
if [ -n "$CONFBUILD" ] && [ -n "$BUILD" ] && [ "$CONFBUILD" != "$BUILD" ]; then
  flag_yel "$(msg BUILD_CONF_NOT_SAVED_YEL "$CONFBUILD" "$BUILD")"; SAVE_MISSING=1
fi
case "$REL" in 13.1) _w="$BUILD_WARN_13_1" ;; *) _w="" ;; esac
[ -n "$_w" ] && [ "${_w%%:*}" = "$BLD" ] && flag_yel "$(msg BUILD_WARN_YEL "$BUILD" "${_w#*:}")"
if [ "$MODE" = online ] && [ -n "$BOOT" ]; then
  NK=$(ls -t /flash/ns-*.gz 2>/dev/null | head -1)
  if [ -n "$NK" ]; then
    NKT=$(mtime_of "$NK"); NKB=$(basename "$NK" .gz); BFB=$(basename "$BOOTFILE" .gz)
    [ -n "$NKT" ] && [ "$NKT" -gt $((BOOT + 300)) ] && [ "$NKB" != "$BFB" ] && flag_yel "$(msg BUILD_STAGED_NOT_BOOTED_YEL "$(basename "$NK")" "$(fmtdate "$NKT")")"
  fi
fi
[ -n "$BOOT" ] && inf "$(msg BUILD_LAST_BOOT "$(fmtdate "$BOOT")" "$(( (NOW - BOOT) / 86400 ))")" 1

# =============================================================================
prof_mark block1; hdr "$(msg HDR_BLOCK2)"
# =============================================================================
S_SP=$(cgc '^add authentication samlAction '); S_IDP=$(cgc '^add authentication samlIdPProfile ')
if [ "${S_SP:-0}" -gt 0 ] || [ "${S_IDP:-0}" -gt 0 ]; then
  SAML=1
  if [ "$VULN9" -eq 1 ]; then inf "$(msg EXPO_SAML_CVE_OPEN "$S_SP" "$S_IDP")" 1
  else inf "$(msg EXPO_SAML "$S_SP" "$S_IDP")" 1; fi
else grn "$(msg EXPO_NO_SAML_OK)"; fi
DTLS=$(cg '^add vpn vserver [^ ]+ (SSL|DTLS) ' | grep -viE -- '-dtls OFF' | wc -l | tr -d ' ')
if [ "${DTLS:-0}" -gt 0 ]; then inf "$(msg EXPO_DTLS "$DTLS")" 1; else grn "$(msg EXPO_NO_DTLS_OK)"; fi
# Konfigurationsschritte aus der CVE-Tabelle (tcpparam:), die auf gefixtem Build noch offen sind
if [ -s "$WORK/isn.txt" ]; then
  if cg '^add (lb|cs|vpn|authentication|gslb|cr) vserver ' | grep -qiE ' (HTTP|SSL|TCP|SSL_TCP|SSL_BRIDGE) '; then
    while read -r cve ctx p; do flag_yel "$(msg EXPO_ISN_STEP_MISSING_YEL "$p" "$cve" "$ctx")"; ISN_OPEN=1; done < "$WORK/isn.txt"
  fi
else
  cg '^set ns tcpParam ' | grep -qiE -- '-enhancedISNGeneration ENABLED' && grn "$(msg EXPO_ISN_ACTIVE_OK)"
fi
PARTS=$(ls "$(dirname "$NSCONF")"/partitions/*/ns.conf 2>/dev/null | wc -l | tr -d ' ')
[ "${PARTS:-0}" -gt 0 ] && inf "$(msg EXPO_PARTITIONS "$PARTS")" 1
MG=$(cg '^add ns ip ' | grep -iE -- '-type SNIP' | grep -iE -- '-mgmtAccess ENABLED' | awk '{print $4}' | tr '\n' ' ' | sed 's/ $//')
[ -n "$MG" ] && flag_yel "$(msg EXPO_MGMT_ON_SNIP_YEL "$MG")"
# Management-Portal (PHP, CTX697263): Adressen und ACL-Mitigation
NSIP=$(cg '^set ns config ' | grep -oE -- '-IPAddress [0-9.]+' | awk '{print $2}' | head -1); [ -n "$NSIP" ] || NSIP=$(cg '^add ns ip ' | grep -iE -- '-type NSIP' | awk '{print $4}' | head -1)
MGMT_ADDRS="$NSIP $MG"; MGMT_ACL_OK=""; MGMT_ACL_NO=""
if [ -z "$(echo "$MGMT_ADDRS" | tr -d ' ')" ]; then inf "$(msg EXPO_MGMT_NSIP_UNKNOWN)" 1
elif [ -n "${MGMT_ACL_RE:-}" ]; then
  for _a in $MGMT_ADDRS; do [ -n "$_a" ] || continue; _re=$(echo "$MGMT_ACL_RE" | sed "s/NSIP_PLACEHOLDER/$(echo "$_a" | sed 's/\./\\./g')/")
    if cg "$_re" >/dev/null 2>&1; then MGMT_ACL_OK="$MGMT_ACL_OK$_a "; else MGMT_ACL_NO="$MGMT_ACL_NO$_a "; fi; done
  if [ "$VULN63" -eq 1 ] && [ -n "$MGMT_ACL_NO" ]; then flag_yel "$(msg EXPO_MGMT_NO_ACL_VULN_YEL "$MGMT_ACL_NO")"
  elif [ -n "$MGMT_ACL_NO" ]; then inf "$(msg EXPO_MGMT_NO_ACL_FIXED "$MGMT_ACL_NO")" 1
  else inf "$(msg EXPO_MGMT_ACL_OK "$MGMT_ACL_OK")" 1; fi
else inf "$(msg EXPO_MGMT_ACL_RULE_MISSING "$RULES_VERSION" "$RULES_MIN")" 1; fi

# =============================================================================
prof_mark block2; hdr "$(msg HDR_BLOCK3)"
# =============================================================================
RESP_ON=0; cg '^enable ns feature ' | grep -qiw RESPONDER && RESP_ON=1
PXN=$(cg '^add policy expression ' | grep -iE "$MITIGATION_RULE_RE" | awk '{print $4}' | tr -d '"' | tr '\n' '|' | sed 's/|$//')
POLRE="$MITIGATION_RULE_RE"; [ -n "$WL_MITIG" ] && POLRE="$POLRE|$WL_MITIG"; [ -n "$PXN" ] && POLRE="$POLRE|$PXN"
cg '^add responder policy ' | grep -iE "$POLRE" | awk '{print "responder " $4}' > "$WORK/mpol_raw.txt"
cg '^add vpn trafficPolicy ' | grep -iE "$POLRE" | awk '{print "traffic " $4}' >> "$WORK/mpol_raw.txt"
MPOL=$(tr -d '"' < "$WORK/mpol_raw.txt" | sort -u)
if [ -z "$MPOL" ]; then
  if [ "$VULN" -eq 1 ] || [ "$VULN9" -eq 1 ]; then flag_yel "$(msg MITIG_NONE_VULN_YEL)"
  else inf "$(msg MITIG_NONE)" 1; fi
else
  TMPM="$WORK/mitig"; : > "$TMPM"; echo "$MPOL" > "$WORK/mpol.txt"
  while read -r kind name; do
    BIND=$(grep -E "^bind (vpn|authentication) vserver .*-policy(Name)? \"?$name\"?( |\$)" "$NSCONF" 2>/dev/null)
    GLOB=$(grep -cE "^bind (responder|vpn) global \"?$name\"?( |\$)" "$NSCONF" 2>/dev/null); NB=$(echo "$BIND" | grep -c .)
    if [ "$NB" -eq 0 ] && [ "${GLOB:-0}" -eq 0 ]; then flag_yel "$(msg MITIG_POLICY_UNBOUND_YEL "$kind" "$name")"
    elif [ "$kind" = responder ]; then
      NAAA=$(echo "$BIND" | grep -ciE -- '-type AAA_REQUEST')
      if [ "$RESP_ON" -eq 0 ]; then flag_yel "$(msg MITIG_RESPONDER_OFF_YEL "$kind" "$name" "$NB")"
      elif [ "$NAAA" -eq 0 ] && [ "$NB" -gt 0 ]; then flag_yel "$(msg MITIG_NO_AAA_REQUEST_YEL "$kind" "$name" "$NB")"
      else grn "$(msg MITIG_RESPONDER_BOUND_OK "$kind" "$name" "$NB" "$NAAA" "${GLOB:+, global $GLOB}")"; echo "MITIG_OK" >> "$TMPM"; fi
    else grn "$(msg MITIG_POLICY_BOUND_OK "$kind" "$name" "$NB")"; echo "MITIG_OK" >> "$TMPM"; fi
    if [ "$CLI_MODE" != none ]; then
      # Hits aus "show <typ> policy <name>" (stat kuerzt Namen auf 12 Zeichen und ignoriert den Parameter)
      if [ "$kind" = responder ]; then H=$(cli "show responder policy $name" | sed -nE 's/^[[:space:]]*Hits:[[:space:]]*([0-9]+).*/\1/p' | head -1); else H=$(cli "show vpn trafficPolicy $name" | sed -nE 's/^[[:space:]]*Hits:[[:space:]]*([0-9]+).*/\1/p' | head -1); fi
      if [ -n "$H" ]; then
        echo "$name	$H" >> "$WORK/hits.tsv"
        PH=""; [ -n "$PREV_JSON" ] && PH=$(perl -ne 'if (/"'"$name"'":\s*"?(\d+)"?/) { print $1; exit }' "$PREV_JSON" 2>/dev/null)
        if [ -n "$PH" ]; then inf "$(msg MITIG_HITS_DELTA "$name" "$H" "$((H - PH))" "$PREV_TS")"; else inf "$(msg MITIG_HITS "$name" "$H")"; fi
      fi
    fi
  done < "$WORK/mpol.txt"
  grep -q MITIG_OK "$TMPM" && MITIG_OK=1
fi
if [ "$CLI_MODE" != none ] && [ "$SAML" -eq 1 ]; then
  if cli "stat denylist global AAA_REQUEST" | grep -qiE 'hits'; then inf "$(msg MITIG_DENYLIST_OK)" 1
  elif cli_missing; then inf "$(msg MITIG_DENYLIST_NONE)" 1; else inf "$(msg MITIG_DENYLIST_UNKNOWN)" 1; fi
fi

# =============================================================================
hdr "$(msg HDR_BLOCK4 "${HOURS}")"
# =============================================================================
MINS=$((HOURS * 60))
logs_in_window() { # Dateien mit Aenderungszeit im Fenster; bei QC_NOW (Testhaken, offline) Fenster relativ zum festen Bezugszeitpunkt
  if [ "$MODE" = offline ] && [ -n "${QC_NOW:-}" ] && [ "$NOW" = "$QC_NOW" ]; then
    find "$LOGDIR" -maxdepth 1 -name "$1" 2>/dev/null | WS=$((NOW - MINS * 60)) perl -ne 'chomp; @s=stat($_); print "$_\n" if @s && $s[9] >= $ENV{WS}' | sort
  else find "$LOGDIR" -maxdepth 1 -name "$1" -mmin -"$MINS" 2>/dev/null | sort; fi; }
NSLOGS=$(logs_in_window 'ns.log*'; logs_in_window 'nsvpn.log*'; logs_in_window 'messages*'; logs_in_window 'notice.log*')
# Logcache (18.3): einmal entpacken und deduplizieren, wenn die Archive zusammen unter LOG_CACHE_MAX_MB liegen
NSLOGS_CACHE=""
if [ -n "$NSLOGS" ]; then _lsz=0; for _f in $NSLOGS; do _lsz=$((_lsz + $(wc -c < "$_f" 2>/dev/null || echo 0))); done
  if [ "$_lsz" -le "$(( ${LOG_CACHE_MAX_MB:-500} * 1048576 ))" ]; then catns $NSLOGS > "$WORK/nslogs.cache" 2>/dev/null && NSLOGS_CACHE="$WORK/nslogs.cache"; fi; fi
prof_mark logcache
ERRLOGS=$(logs_in_window 'httperror*'); AUTHLOGS=$(logs_in_window 'auth.log*'); MGMTLOGS=$(logs_in_window 'httpaccess.log*'); CRONLOGS=$(logs_in_window 'cron*')
_lc() { echo "$1" | grep -c .; }
# net24_summary: liest "anzahl adresse" je Zeile von stdin, gibt "a.b.c.0/24 (n Adressen, m Requests)" absteigend aus
net24_summary() { awk '{ split($2, o, "."); if (o[4]=="") next; n=o[1] "." o[2] "." o[3] ".0/24"; a[n]++; r[n]+=$1 } END { for (n in a) printf "%s (%d Adresse(n), %d Request(s))\n", n, a[n], r[n] }' | sort -t'(' -k2 -rn | tr '\n' ' ' | sed 's/ $//'; }
# log_lines_in <datei-mit-zeilen> <dateien...>: "datei (n), ..." je Logdatei, wie viele der gefundenen Zeilen darin stehen
log_lines_in() { _lf="$1"; shift; for _f in "$@"; do [ -f "$_f" ] || continue; case "$_f" in *ns.log*|*nsvpn*|*messages*|*notice*) _n=$(catns "$_f" | grep -aFxc -f "$_lf") ;; *) _n=$(catlogs "$_f" | grep -aFxc -f "$_lf") ;; esac; [ "$_n" -gt 0 ] && printf '%s (%s), ' "$_f" "$_n"; done | sed 's/, $//'; }
# log_hits <ERE> <dateien...>: "datei (n), datei (n)" fuer die Zeile "Log:" im Befundblock
log_hits() { _re="$1"; shift; for _f in "$@"; do [ -f "$_f" ] || continue; case "$_f" in *ns.log*|*nsvpn*|*messages*|*notice*) _n=$(catns "$_f" | grep -acE "$_re") ;; *) _n=$(catlogs "$_f" | grep -acE "$_re") ;; esac; [ "$_n" -gt 0 ] && printf '%s (%s), ' "$_f" "$_n"; done | sed 's/, $//'; }
is_internal_ip() { case "$1" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|127.*) return 0 ;; esac; [ -n "$MGMT_NET_RE" ] && echo "$1" | grep -qE "$MGMT_NET_RE" && return 0
  if is_trusted_ip "$1"; then trust_event "$1" "$(msg TRUST_EVT_INTERNAL)"; return 0; fi; return 1; }
ACCLOGS=$(logs_in_window 'httpaccess*')
# Obergrenze fuer Access-Logs: neueste zuerst, bis ACCESS_LOG_MAX_MB
if [ "${ACCESS_LOG_MAX_MB:-0}" -gt 0 ] && [ -n "$ACCLOGS" ]; then
  ACCLOGS=$(for f in $(ls -t $ACCLOGS 2>/dev/null); do echo "$f"; done | perl -ne 'BEGIN{$m=shift; $t=0} chomp; @s=stat($_); $t+=$s[7]; print "$_\n" if $t <= $m*1048576' "$ACCESS_LOG_MAX_MB")
fi
COVERAGE=full; COVERAGE_WHY=""; UNREAD=0
for _f in $NSLOGS $ACCLOGS $ERRLOGS $AUTHLOGS $MGMTLOGS; do [ -r "$_f" ] || UNREAD=$((UNREAD+1)); done
[ -z "$NSLOGS" ] && { COVERAGE=partial; COVERAGE_WHY="$COVERAGE_WHY$(msg TRACE_COV_NO_NSLOG_FRAG)"; }
[ -z "$ACCLOGS" ] && { COVERAGE=partial; COVERAGE_WHY="$COVERAGE_WHY$(msg TRACE_COV_NO_HTTPACCESS_FRAG)"; }
[ "$UNREAD" -gt 0 ] && { COVERAGE=partial; COVERAGE_WHY="$COVERAGE_WHY$(msg TRACE_COV_UNREADABLE_FRAG "$UNREAD")"; }
# Rotation: reicht die aelteste Datei einer Logfamilie nicht bis zum Fensterbeginn, ist das Fenster nur teilweise abgedeckt (18.1)
WIN_START=$((NOW - HOURS * 3600)); ROT_NOTE=""
[ "$MODE" = online ] && for _fam in ns.log messages httpaccess; do
  _old=$(ls -tr "$LOGDIR"/$_fam* 2>/dev/null | head -1); [ -n "$_old" ] || continue
  _oe=$(mtime_of "$_old"); [ -n "$_oe" ] || continue; _cnt=$(ls "$LOGDIR"/$_fam* 2>/dev/null | wc -l | tr -d ' ')
  _fd=$(catlogs "$_old" | head -50 | log_date_first); _reach="${_fd:-$(fmtdate "$_oe")}"
  if [ "$_oe" -gt "$((WIN_START + 3600))" ]; then _days=$(( (NOW - _oe) / 86400 + 1 )); ROT_NOTE="$ROT_NOTE$(msg TRACE_COV_ROTATION_FRAG "$_fam" "$_reach" "$_cnt" "$_days")"; fi
done
if [ -n "$ROT_NOTE" ]; then COVERAGE=partial; COVERAGE_WHY="$COVERAGE_WHY$ROT_NOTE"; inf "$(msg TRACE_COV_ROTATION_INFO "$(fmtdate "$WIN_START")" "$ROT_NOTE")" 1; fi
_npf=$(catlogs $NSLOGS | grep -ac 'nsprofmon_mgmt\.pl'); [ "${_npf:-0}" -gt 0 ] && inf "$(msg TRACE_NSPROF_DIVERTED "$_npf")" 1
inf "$(msg TRACE_LOGS_READ "$(_lc "$NSLOGS")" "$(_lc "$ACCLOGS")" "$(_lc "$ERRLOGS")" "$(_lc "$AUTHLOGS")" "$(_lc "$MGMTLOGS")" "$(_lc "$CRONLOGS")" "$( [ "$UNREAD" -gt 0 ] && echo "$(msg TRACE_LOGS_UNREADABLE_FRAG "$UNREAD")")")" 1
HOSTS=""
prof_mark block3
if [ -z "$NSLOGS" ]; then flag_yel "$(msg TRACE_NO_NSLOG_YEL "$LOGDIR")"
else
  INJ_PAT="$TRIGGER_RE|$OBFUSC_RE|[;|&\`]([[:space:]]|%20)*($CMD_NAMES)([[:space:]<>;|&\`\$]|%20|%3B|\\\$|$)|(%3B|%7C|%26)($CMD_NAMES)(%20|%24|%3B|%7C|$)"
  INJ=$(catns $NSLOGS | grep -avE "$ADMIN_CMD_RE" | grep -aiE "$LOGON_HINT_RE" | grep -aE "$INJ_PAT" | sort -u)
  INJ_CSP=""; if [ -n "$CSP_REPORT_RE" ]; then catns $NSLOGS | grep -aE "$CSP_REPORT_RE" > "$WORK/csp_all.txt"; INJ_CSP=$(grep -aE "$INJ_PAT" "$WORK/csp_all.txt" | sort -u); INJ=$(printf '%s\n' "$INJ" | grep -avE "$CSP_REPORT_RE"); fi
  NCSP=$(printf '%s\n' "$INJ_CSP" | grep -c .)
  # Grundlast: CSP-Reports ohne Payload (Browser-Erweiterungen, Fremdscripte); haeufigste blockierte Quellen
  if [ -n "$CSP_REPORT_RE" ] && [ -s "$WORK/csp_all.txt" ]; then grep -avE "$INJ_PAT" "$WORK/csp_all.txt" > "$WORK/csp_base.txt"; NCSP_BASE=$(grep -c . "$WORK/csp_base.txt")
    if [ "${NCSP_BASE:-0}" -gt 0 ]; then inf "$(msg TRACE_CSP_BASE_INFO "$NCSP_BASE" "$(grep -aoE 'blocked page [^ ]+' "$WORK/csp_base.txt" | sed 's/^blocked page //' | sort | uniq -c | sort -rn | head -5 | awk '{ printf "%s (%s) ", $2, $1 }')")" 1; fi; fi
  # 18.20: Hostnamen aus CSP-Reports ("accessing page https://<name>") und Responder-Zeilen ("Hostname: <name>") sind
  # Absender-Werte. Eigene (Config, OWN_DOMAINS) gehen wie bisher in die Zuordnungstabelle. Die uebrigen nennt der Report als
  # INFO. Hat der Betreiber OWN_DOMAINS gesetzt, sind sie fremd und bleiben im anon-Report lesbar. Ohne OWN_DOMAINS laesst sich
  # der eigene oeffentliche Gateway-Name nicht von einem fremden unterscheiden, wenn er nicht in ns.conf steht: dann wird der
  # einzelne Name wie bis 18.19 maskiert (Datenschutz zuerst), aber ohne Domain-Regel; Werte der Angreifer-Listen nie.
  : > "$WORK/hosts_own.txt"; : > "$WORK/hosts_foreign.tsv"
  catns $NSLOGS 2>/dev/null | grep -aE 'accessing page https?://[A-Za-z0-9.-]+|Hostname: [A-Za-z0-9.-]+' > "$WORK/hostlines.txt"
  if [ -s "$WORK/hostlines.txt" ]; then
    awk '{ h = ""; t = ""; s = ""
        if (match($0, /accessing page https?:\/\/[A-Za-z0-9.-]+/)) { h = substr($0, RSTART, RLENGTH); sub(/^accessing page https?:\/\//, "", h); t = "csp" }
        else if (match($0, /Hostname: [A-Za-z0-9.-]+/)) { h = substr($0, RSTART + 10, RLENGTH - 10); t = "responder"
          if (match($0, /from IP [0-9]+[.][0-9]+[.][0-9]+[.][0-9]+/)) s = substr($0, RSTART + 8, RLENGTH - 8) }
        h = tolower(h); sub(/[.]+$/, "", h); if (h == "" || h ~ /^[0-9.]+$/) next
        k = h "\t" t; c[k]++; if (s != "" && !((k, s) in seen)) { seen[k, s] = 1; ns[k]++; if (ns[k] <= 3) sl[k] = (sl[k] == "" ? s : sl[k] "," s) } }
      END { for (k in c) print c[k] "\t" k "\t" (sl[k] == "" ? "-" : sl[k] (ns[k] > 3 ? ",+" (ns[k] - 3) : "")) }' "$WORK/hostlines.txt" | sort -t"$(printf '\t')" -k1,1nr -k2,2 > "$WORK/hosts_all.tsv"
    # ein Durchlauf statt eines Prozesses je Name: Scanner schicken hunderte verschiedene Hostnamen
    own_build
    awk -F'\t' 'FILENAME == ARGV[1] { cfg[$0] = 1; next } FILENAME == ARGV[2] { own[++no] = $0; next }
      { n = $2; o = (n in cfg) ? 1 : 0
        if (!o) for (i = 1; i <= no; i++) { d = own[i]; if (n == d || (length(n) > length(d) && substr(n, length(n) - length(d)) == "." d)) { o = 1; break } }
        print (o ? "O" : "F") "\t" $0 }' "$WORK/anon_cfgnames.txt" "$WORK/anon_own.txt" "$WORK/hosts_all.tsv" > "$WORK/hosts_class.tsv"
    awk -F'\t' '$1 == "O" { print $3 }' "$WORK/hosts_class.tsv" > "$WORK/hosts_own.txt"
    awk -F'\t' '$1 == "F" { print $2 "\t" $3 "\t" $4 "\t" $5 }' "$WORK/hosts_class.tsv" > "$WORK/hosts_foreign.tsv"
    [ -z "$OWN_OK" ] && cut -f2 "$WORK/hosts_foreign.tsv" >> "$WORK/hosts_own.txt"
    NHF=$(cut -f2 "$WORK/hosts_foreign.tsv" | sort -u | grep -c .)
    if [ "$NHF" -gt 0 ]; then
      if [ -n "$OWN_OK" ]; then inf "$(msg TRACE_HOST_FOREIGN_INFO "$NHF")" 1; else inf "$(msg TRACE_HOST_UNKNOWN_INFO "$NHF")" 1; fi; _hi=0
      while IFS="$(printf '\t')" read -r _hc _hn _ht _hs; do _hi=$((_hi + 1)); [ "$_hi" -le 15 ] || continue
        if [ "$_ht" = csp ]; then _htx="$(msg TRACE_HOST_TYPE_CSP_FRAG)"; else _htx="$(msg TRACE_HOST_TYPE_RESP_FRAG)"; fi
        _hr=""; echo "$_hn" | grep -qiE "${ATTACKER_DOM_RE:-^\$}" && _hr="$(msg TRACE_HOST_IN_RULES_FRAG)"
        out "          | $(msg TRACE_HOST_FOREIGN_ROW "$_hn" "$_htx" "$_hc" "$_hs" "$_hr")" 1
      done < "$WORK/hosts_foreign.tsv"
      [ "$_hi" -gt 15 ] && out "          | $(msg TRACE_HOST_FOREIGN_MORE "$((_hi - 15))")" 1
    fi
  fi
  if [ "$NCSP" -gt 0 ]; then TRACES=1
    _cf=$(printf '%s\n' "$INJ_CSP" | head -1 | awk '{print $1, $2, $3}'); _cl=$(printf '%s\n' "$INJ_CSP" | tail -1 | awk '{print $1, $2, $3}')
    if [ "${CSP_SCAN_LEVEL:-red}" = yellow ]; then flag_yel "$(msg TRACE_CSP_INJ_RED "$NCSP" "$_cf" "$_cl")"; else flag_red "$(msg TRACE_CSP_INJ_RED "$NCSP" "$_cf" "$_cl")"; fi
    printf '%s\n' "$INJ_CSP" | LINE_MAX=0 show 5 1
    out "          | $(msg TRACE_CSP_INJ_WHAT_DET)" 1
    # Quelle: POST auf den CSP-Report-Pfad im Access-Log innerhalb von 120 s um die Zeiten der Reports
    _csrc=""
    if [ -n "$ACCLOGS" ] && [ -n "$CSP_REPORT_PATH_RE" ]; then
      _csrc=$(catlogs $ACCLOGS | grep -aE "\"POST [^\"]*($CSP_REPORT_PATH_RE)" | CSP_LINES="$INJ_CSP" perl -MTime::Local -ne '
        my %M=(Jan=>0,Feb=>1,Mar=>2,Apr=>3,May=>4,Jun=>5,Jul=>6,Aug=>7,Sep=>8,Oct=>9,Nov=>10,Dec=>11); my $now=time; my $y=(localtime $now)[5]+1900;
        BEGIN { } our %t; if (!%t) { for my $l (split /\n/, $ENV{CSP_LINES}) { next unless $l =~ /^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) / && exists $M{$1}; my $e=eval { timelocal($5,$4,$3,$2,$M{$1},$y) }; next unless defined $e; $e=timelocal($5,$4,$3,$2,$M{$1},$y-1) if $e > $now+86400; $t{$e}=1 } }
        if (m{^(\d+\.\d+\.\d+\.\d+) .*\[(\d+)/([A-Z][a-z][a-z])/(\d\d\d\d):(\d\d):(\d\d):(\d\d)}) { my $ip=$1; my $e=timelocal($7,$6,$5,$2,$M{$3},$4); for my $c (keys %t) { if (abs($e-$c) <= 120) { print "$ip\n"; last } } }' | sort | uniq -c | sort -rn | awk '{ print $2 "\t" $1 }')
    fi
    if [ -n "$_csrc" ]; then echo "$_csrc" | while IFS="$(printf '\t')" read -r _ip _n; do out "          | $(msg TRACE_CSP_SRC_DET "$_ip" "$_n" "$(blocked_tag "$_ip")")" 1; ip_note csp_scanner "$_ip" "$_n" "$(msg ADDR_SRC_CSP)"; done
    else out "          | $(msg TRACE_CSP_SRC_NONE_DET)" 1; fi
    # Zu tun mit Firewall-Suche: lokales Zeitfenster (Reports tragen GMT), Gateway-VIPs, Access-Log-Gegenprobe
    _cfe=$(printf '%s\n' "$INJ_CSP" | grep -aoE '[0-9]{4}/[0-9]{2}/[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2} GMT' | sort | sed -n '1p;$p' | tr '\n' ' ')
    _cwin=$(printf '%s' "$_cfe" | perl -MTime::Local -MPOSIX -ne 'my @e; while (m{(\d{4})/(\d{2})/(\d{2}):(\d{2}):(\d{2}):(\d{2}) GMT}g) { push @e, timegm($6,$5,$4,$3,$2-1,$1) } if (@e) { my ($a,$b)=($e[0],$e[-1]); print strftime("%d.%m. %H:%M", localtime($a-180)), "-", strftime("%H:%M", localtime($b+180)), " (", strftime("%H:%M", gmtime($a)), "-", strftime("%H:%M", gmtime($b)), " GMT)" }')
    _cvip=$(cg '^add (vpn|cs) vserver ' | awk '{print $5}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^0\.0\.0\.0$' | sort -u | tr '\n' ' ')
    _cgrep=$(printf '%s' "$_cfe" | perl -MTime::Local -MPOSIX -ne 'my @e; while (m{(\d{4})/(\d{2})/(\d{2}):(\d{2}):(\d{2}):(\d{2}) GMT}g) { push @e, timegm($6,$5,$4,$3,$2-1,$1) } if (@e) { my %h; for (my $t=$e[0]; $t<=$e[-1]+3599; $t+=3600) { $h{strftime("%H", localtime $t)}=1 } print strftime("%d/%b/%Y:", localtime $e[0]), "(", join("|", sort keys %h), ")" }')
    out "          | $(msg TRACE_CSP_TODO1_DET "${_cwin:--}")" 1
    out "          | $(msg TRACE_CSP_TODO2_DET "${_cvip:-<VIP> }")" 1
    out "          | $(msg TRACE_CSP_TODO3_DET "${_cgrep:-DD/Mon/YYYY:HH}")" 1
    out "          | $(msg TRACE_CSP_TODO4_DET)" 1
  fi
  NINJ=$(printf '%s\n' "$INJ" | grep -c .)
  if [ "$NINJ" -gt 0 ]; then
    FIRST=$(printf '%s\n' "$INJ" | head -1 | awk '{print $1,$2,$3}'); LAST=$(printf '%s\n' "$INJ" | tail -1 | awk '{print $1,$2,$3}')
    INJ_DATE=$(log_date "$(printf '%s\n' "$INJ" | tail -1)")
    # Abdeckung durch Sperrliste: alle Download-Hosts (und, falls bekannt, alle Quell-IPs) gesperrt vor dem Datum des letzten Versuchs
    INJ_COVERED=0
    if [ "$BLOCKED_N" -gt 0 ] && [ "$VULN" -eq 0 ]; then
      _hosts=$(printf '%s\n' "$INJ" | grep -oE '(https?://|ftp://|fetch |curl |wget )[^ "'"'"']*' | grep -oE '([0-9]+\.){3}[0-9]+' | sort -u); _all=1; _n=0
      for _h in $_hosts; do _n=$((_n+1)); blocked_covers "$_h" "${INJ_DATE:-9999-99-99}" || _all=0; done
      [ "$_n" -gt 0 ] && [ "$_all" -eq 1 ] && INJ_COVERED=1
    fi
    if [ "$INJ_COVERED" -eq 1 ]; then
      flag_org "$(msg TRACE_INJ_COVERED_ORG "$NINJ" "$FIRST" "$LAST")"
      for _h in $_hosts; do out "$(msg TRACE_INJ_COVERED_HOST_DET "          | $_h" "$(blocked_tag "$_h" | sed 's/^ (//; s/)$//')" "${INJ_DATE:-?}")" 1; done
      out "          | $(msg TRACE_INJ_COVERED_TODO_DET)" 1
    else
    TRACES=1
    flag_red "$(msg TRACE_INJ_RED "$NINJ" "$FIRST" "$LAST")"
    fi
    printf '%s\n' "$INJ" | LINE_MAX=0 show 5 1
    NPPE=$(printf '%s\n' "$INJ" | grep -oE '[0-9]+-PPE-[0-9]+' | sort -u | grep -c .)
    HOSTS=$(printf '%s\n' "$INJ" | sed -e 's/\${IFS}/ /g' -e 's/%24%7BIFS%7D/ /g' -e 's/%20/ /g' \
            | grep -aoiE '((fetch|curl|wget|tftp|nc)[[:space:]][^;|&]*|(https?|ftp)://[^;|&[:space:]]*)' \
            | grep -aoiE '(https?|ftp)://[A-Za-z0-9._-]+|(^|[[:space:]])([0-9]{1,3}\.){3}[0-9]{1,3}' \
            | sed -E -e 's#^[[:space:]]*##' -e 's#^[A-Za-z]+://##' | sort -u | head -10)
    for _h in $HOSTS; do echo "$_h" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' && ip_note payload_download_host "$_h" 1 "$(msg ADDR_SRC_INJ_LINE)"; done
    SRC=""
    # Quell-IP: Injection-Zeiten (Syslog, Appliance-Zeitzone) gegen Logon-Requests im Access-Log (eigener Offset).
    # Offset-Suche in 15-Minuten-Schritten; ein Offset != 0 gilt nur, wenn er mindestens 2 und mindestens die
    # Haelfte der Versuchszeiten trifft.
    if [ -n "$ACCLOGS" ]; then
      SRC_KIND=login; SRC_FILTER="\"(POST|GET) [^\"]*($LOGIN_PATH_RE)"
      # Responder-Zeilen: der Request kam nie beim Webserver an (kein Access-Log); Quelle steht in der Zeile, wenn die Policy sie protokolliert
      if printf '%s\n' "$INJ" | grep -aq 'RESPONDER'; then SRC_KIND=line
        SRC=$(printf '%s\n' "$INJ" | grep -aoiE '(from IP|Client_ip|CLIENT\.IP\.SRC|client ip|src_ip|srcip)[ :=]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort | uniq -c | sort -rn | awk -v m="$(msg_raw TRACE_INJ_SRC_LINES_FRAG)" -v nin="$NINJ" '{ t=m; gsub(/%1/, $2, t); gsub(/%2/, $1, t); gsub(/%3/, nin, t); print $2 "\t-\t-\t" substr(t, length($2)+1) }')
      else
      SRC=$(catlogs $ACCLOGS | grep -aE "$SRC_FILTER" | INJ_LINES="$INJ" MSG_MATCH="$(msg_raw TRACE_INJ_SRC_MATCH_FRAG)" MSG_OFF="$(msg_raw TRACE_INJ_SRC_OFFSET_FRAG)" perl -MTime::Local -e '
        my %M=(Jan=>0,Feb=>1,Mar=>2,Apr=>3,May=>4,Jun=>5,Jul=>6,Aug=>7,Sep=>8,Oct=>9,Nov=>10,Dec=>11); my $now=time; my %t;
        for my $l (split /\n/, $ENV{INJ_LINES}) {
          next unless $l =~ /^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) / && exists $M{$1};
          my $y=(localtime $now)[5]+1900; my $e=eval { timelocal($5,$4,$3,$2,$M{$1},$y) }; next unless defined $e;
          $e=timelocal($5,$4,$3,$2,$M{$1},$y-1) if $e > $now+86400; $t{$e}=1 }
        my @acc;
        while (<STDIN>) { next unless /^(\d+\.\d+\.\d+\.\d+)\s.*?\[(\d\d)\/([A-Z][a-z]{2})\/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)\]/ && exists $M{$3};
          my $ip=$1; my $e=eval { timegm($7,$6,$5,$2,$M{$3},$4) }; next unless defined $e; $e -= ($8 eq "-" ? -1 : 1)*($9*3600+$10*60); push @acc,[$ip,$e] }
        my $nt=scalar keys %t; my ($best,$bestn,%bh)=(0,-1);
        for my $off (0, map { ($_*900, -$_*900) } 1..56) {
          my %h; for my $a (@acc) { for my $d (-5..5) { my $k=$a->[1]+$d-$off; $h{$a->[0]}{$k}=1 if $t{$k} } }
          my %all; for my $ip (keys %h) { $all{$_}=1 for keys %{$h{$ip}} } my $n=scalar keys %all;
          if ($off==0 && $n>0) { ($best,$bestn)=(0,$n); %bh=%h; last }
          if ($n>$bestn) { ($best,$bestn)=($off,$n); %bh=%h } }
        if ($best!=0 && ($bestn<2 || $bestn*2<$nt)) { %bh=(); $bestn=0 }
        for my $ip (sort { scalar(keys %{$bh{$b}}) <=> scalar(keys %{$bh{$a}}) } keys %bh) {
          my $n=scalar keys %{$bh{$ip}}; my $o=""; if ($best) { $o=$ENV{MSG_OFF}; my $h=sprintf("%g", abs($best)/3600); $o =~ s/%1/$h/ } my $t=$ENV{MSG_MATCH}; $t =~ s/%1/$ip/; $t =~ s/%2/$n/; $t =~ s/%3/$nt/; $t =~ s/%4/$o/; print "$ip\t$n\t$nt\t" . substr($t, length($ip)) . "\n" }
      ' 2>/dev/null | head -5)
      fi
      [ -n "$SRC" ] && echo "$SRC" | cut -f1 | while read -r _ip; do if [ "$SRC_KIND" = line ]; then ip_note injection_source "$_ip" 1 "$(msg ADDR_SRC_RESPONDER_LINE)" "" "" "" injection_line; else ip_note injection_source "$_ip" 1 "$(msg ADDR_SRC_LOGON_AT_ATTEMPT)" "" "" "" injection_access; fi; done
    fi
    # 18.18: liefert das Access-Log keine Quelle (rotiert oder nicht vorhanden), steht sie oft in den Befundzeilen selbst:
    # AAA LOGIN_FAILED nennt Client_ip, "Authentication is rejected" nennt client ip. Der Absender kontrolliert Teile der
    # Zeile (Kontoname, Browser) und kann dort ein zweites solches Feld unterbringen; deshalb zaehlen nur Zeilen mit
    # genau einem Feld. Eine so gefundene Adresse ist nicht gegen einen Logon-Request bestaetigt; der Report sagt das.
    if [ -z "$SRC" ] && [ "${SRC_KIND:-}" != line ]; then
      printf '%s\n' "$INJ" > "$WORK/inj_src.txt"
      SRC=$(awk '{ l = tolower($0); c = l; n = gsub(/(client_ip|client ip)[ :=]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/, "&", c); if (n != 1) next
          match(l, /(client_ip|client ip)[ :=]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/); f = substr(l, RSTART, RLENGTH); sub(/^.*[ :=]/, "", f); cnt[f]++ }
        END { for (ip in cnt) print cnt[ip] "\t" ip }' "$WORK/inj_src.txt" | sort -rn | awk -F'\t' -v m="$(msg_raw TRACE_INJ_SRC_LINES_FRAG)" -v nin="$NINJ" '{ t=m; gsub(/%1/, $2, t); gsub(/%2/, $1, t); gsub(/%3/, nin, t); print $2 "\t-\t-\t" substr(t, length($2)+1) }')
      if [ -n "$SRC" ]; then SRC_KIND=inline
        echo "$SRC" | cut -f1 | while read -r _ip; do ip_note injection_source "$_ip" 1 "$(msg ADDR_SRC_INJ_CLIENT_FIELD)" "" "" "" injection_line; done
      fi
    fi
    # Befundblock: Wann, Ergebnis, Download-Host, Quelle, Zu tun
    out "          | $(msg TRACE_INJ_WHEN_DET "$FIRST" "$LAST" "$NINJ" "${NPPE:-?}" "$( [ "${NPPE:-0}" -gt 1 ] && echo "$(msg TRACE_INJ_ONE_WAVE_FRAG)")")" 1
    echo "$INJ" > "$WORK/inj_lines.txt"; out "          | $(msg TRACE_LOG_DET "$(log_lines_in "$WORK/inj_lines.txt" $NSLOGS)")" 1
    if [ "$VULN" -eq 1 ]; then out "          | $(msg TRACE_INJ_RESULT_VULN_DET "$BUILD")" 1
    elif [ "$INJ_COVERED" -eq 1 ]; then out "          | $(msg TRACE_INJ_RESULT_COVERED_DET)" 1
    else out "          | $(msg TRACE_INJ_RESULT_NO_EFFECT_DET "$BUILD" "$( [ "${MITIG_OK:-0}" -eq 1 ] && echo "$(msg TRACE_INJ_MITIG_ANSWERED_FRAG)")")" 1
      [ "$SAML" -eq 1 ] && [ "$VULN9" -eq 1 ] && out "          | $(msg TRACE_INJ_SAML_CAUTION_DET)" 1; fi
    if [ -n "$HOSTS" ]; then
      for _h in $HOSTS; do
        _bi=$(blocked_info "$_h"); _bl="$(msg TRACE_NO)"; [ -n "$_bi" ] && { _s=$(echo "$_bi" | cut -d'|' -f2); _bl="$(msg TRACE_YES)"; [ -n "$_s" ] && _bl="$_bl$(msg TRACE_BLOCKED_SINCE_FRAG "$_s")"; }
        _rs=$(ioc_src_raw ip "$_h"); _rl="$(msg TRACE_NO)"; [ -n "$_rs" ] && _rl="$(msg TRACE_RULES_YES_FRAG "$_rs")"
        out "          | $(msg TRACE_INJ_DLHOST_DET "$_h" "$_bl" "$_rl")$(expired_tag "$_h")" 1
      done
    else out "          | $(msg TRACE_INJ_DLHOST_NONE_DET)" 1; fi
    if [ -n "$SRC" ]; then
      # Felder: ip, Treffer, Versuchszeiten, Text; leere Zahlen stehen als "-", weil Tabs als IFS-Whitespace zusammenfallen
      echo "$SRC" | while IFS="$(printf '\t')" read -r _ip _n _mt _ld; do _w=""; case "$_mt" in ''|-) ;; *) [ "$_mt" -gt 1 ] && [ "${_n:-0}" -eq 1 ] && _w="$(msg TRACE_SRC_WEAK_FRAG)" ;; esac; _ld=$(echo "$_ld" | sed 's/^ *//')
          if [ "$SRC_KIND" = line ]; then _same=""; echo "$HOSTS" | grep -qx "$_ip" && _same="$(msg TRACE_SRC_SAME_AS_DLHOST_FRAG)"; out "          | $(msg TRACE_INJ_SRC_RESPONDER_DET "$_ip" "$_ld" "$_same" "$(blocked_tag "$_ip")" "$(trusted_tag "$_ip")")" 1
          elif [ "$SRC_KIND" = inline ]; then out "          | $(msg TRACE_INJ_SRC_INLINE_DET "$_ip" "$_ld" "$(blocked_tag "$_ip")" "$(trusted_tag "$_ip")")" 1
          else out "          | $(msg TRACE_INJ_SRC_ACCESS_DET "$_ip" "$_ld" "$_w" "$(blocked_tag "$_ip")" "$(trusted_tag "$_ip")")" 1; fi; done
    elif [ "$SRC_KIND" = line ]; then out "          | $(msg TRACE_INJ_SRC_UNKNOWN_RESP_DET)" 1
    elif [ -n "$ACCLOGS" ]; then out "          | $(msg TRACE_INJ_SRC_UNKNOWN_NOREQ_DET)" 1
    else out "          | $(msg TRACE_INJ_SRC_UNKNOWN_NOLOG_DET)" 1; fi
    if [ "$VULN" -eq 1 ]; then
      out "          | $(msg TRACE_INJ_TODO_VULN1_DET)" 1
      out "          | $(msg TRACE_INJ_TODO_VULN2_DET)" 1
    elif [ "$INJ_COVERED" -eq 1 ]; then out "          | $(msg TRACE_TODO_NOTHING_BLOCK_DET)" 1
    else
      _z=1
      for _h in $HOSTS; do out "          | $(msg TRACE_INJ_TODO_FW_DET "$_z" "$_h" "$FIRST")" 1; _z=$((_z+1)); break; done
      [ -z "$SRC" ] && [ "$SRC_KIND" != line ] && { out "          |$(msg TRACE_INJ_TODO_FETCH_LOG_DET " $_z" "$FIRST")" 1; _z=$((_z+1)); }
      [ -z "$SRC" ] && [ "$SRC_KIND" = line ] && { out "          |$(msg TRACE_INJ_TODO_RESP_AUDIT_DET " $_z" "$FIRST")" 1; _z=$((_z+1)); }
      [ -n "$HOSTS" ] && out "          |$(msg TRACE_INJ_TODO_BLOCK_HOST_DET " $_z")" 1
    fi
  else grn "$(msg TRACE_INJ_NONE_OK "${HOURS}")"; fi
  prof_mark b4-injection
  # --- Prozessabstuerze (Pitboss und Kernel): Ereignisse je Prozess und PID, Restart-Zaehler, Core-Verzeichnisse
  if [ -n "${PITBOSS_RE:-}" ] && [ -n "${KERNEL_EXIT_RE:-}" ]; then
    catns $NSLOGS | grep -aE "$PITBOSS_RE|$KERNEL_EXIT_RE" > "$WORK/crash_lines.txt"
    # Apache-Worker-Abstuerze aus dem Webserver-Fehlerlog (Format "[Thu Oct 23 10:01:00.100000 2026] [core:notice] [pid 1200] AH00052: child pid 1234 exit signal Segmentation fault (11)")
    [ -n "${HTTPERR_CRASH_RE:-}" ] && catlogs $ERRLOGS | grep -aE "$HTTPERR_CRASH_RE" >> "$WORK/crash_lines.txt"
    # Zeile -> datum TAB zeit TAB proc TAB pid TAB art TAB wert   (art: died|signal|restart|restarts|escalate)
    perl -e '
      my %M=(Jan=>"01",Feb=>"02",Mar=>"03",Apr=>"04",May=>"05",Jun=>"06",Jul=>"07",Aug=>"08",Sep=>"09",Oct=>"10",Nov=>"11",Dec=>"12"); my $cy=(localtime)[5]+1900;
      # Zeit einheitlich aus dem Syslog-Kopf (Lokalzeit der Appliance); die GMT-Angabe der PPE-Zeilen nur, wenn der Kopf fehlt
      while (<STDIN>) { chomp; my ($d,$t)=("",""); if (/^([A-Z][a-z]{2}) +(\d+) (\d\d:\d\d:\d\d)/) { $d=sprintf("%04d-%s-%02d",$cy,$M{$1},$2); $t=$3 } elsif (m{(\d\d)/(\d\d)/(\d{4}):(\d\d:\d\d:\d\d)}) { $d="$3-$1-$2"; $t=$4 }
        if (/^\[([A-Z][a-z]{2}) ([A-Z][a-z]{2}) +(\d+) (\d\d:\d\d:\d\d)(?:\.\d+)? (\d{4})\]/) { $d=sprintf("%04d-%s-%02d",$5,$M{$2},$3); $t=$4 }
        if (/AH00052: child pid (\d+) exit signal [A-Za-z ]+ \((\d+)\)/) { print "$d\t$t\thttpd\t$1\tsignal\t$2\n"; next }
        if (/kernel: pid (\d+) \(([^)]+)\), jid \d+, uid \d+: exited on signal (\d+)/) { print "$d\t$t\t$2\t$1\tsignal\t$3\n"; next }
        if (/(\S+) \((\d+)\) unexpectedly died/) { print "$d\t$t\t$1\t$2\tdied\t\n"; next }
        if (/collecting core dump on (\S+) \((\d+)\)/) { print "$d\t$t\t$1\t$2\tdied\t\n"; next }
        if (/kernel: Core dump of pid (\d+) \(([^)]+)\)/) { print "$d\t$t\t$2\t$1\tdied\t\n"; next }
        if (/Adding pitboss watch on \((\d+)\) for \(/) { next }
        if (/pitboss\[\d+\]: proc (\S+) \((\d+)\) SIGNALED/) { print "$d\t$t\t$1\t$2\tdied\t\n"; next }
        if (/pitboss\[\d+\]: proc (\S+) \((\d+)\) EXITED with status 0x([0-9a-f]+)/) { my $st=hex($3); my $sig=($st>=128 ? $st-128 : 0); print "$d\t$t\t$1\t$2\t".($sig>0 ? "status" : "died")."\t$sig\n"; next }
        if (/Restarting process (\S+) old pid \((\d+)\)/) { print "$d\t$t\t$1\t$2\trestart\t\n"; next }
        if (/New pid \((\d+)\) for \(([^)]+)\) restarts \((\d+)\)/) { print "$d\t$t\t$2\tnew\trestarts\t$3\n"; next }
        if (/maximum number of restarts|declaring system failure/i) { print "$d\t$t\t?\t?\tescalate\t$_\n"; next } }' < "$WORK/crash_lines.txt" > "$WORK/crash.tsv"
    # Ereignis = Prozess + gestorbene PID + Tag; Restart-Zaehler je Prozess als Hoechstwert; Eskalation als eigenes Ereignis
    # Ereignis = Prozess + gestorbene PID + Tag; Restart-Zaehler je Ereignis aus der naechsten "New pid ... restarts (n)"-Zeile desselben Prozesses
    sort -t"$(printf '\t')" -k1,1 -k2,2 "$WORK/crash.tsv" | awk -F'\t' -v mesc="$(msg TRACE_CRASH_ESCALATION_FRAG)" '
      $5=="died" || $5=="signal" || $5=="restart" || $5=="status" { k=$3 SUBSEP $4 SUBSEP $1; if (!(k in ev)) { ev[k]=1; ord[++n]=k; ep[k]=$3; eid[k]=$4; ed[k]=$1; et[k]=$2; pend[$3]=k } if ($5=="signal") es[k]=$6; if ($5=="status" && es[k]=="") es[k]=$6; if ($2 < et[k] || et[k]=="") et[k]=$2 }
      $5=="restarts" { if ($3 in pend) { rs[pend[$3]]=$6+0; delete pend[$3] } }
      $5=="escalate" { k="ESC" SUBSEP ++m; ord[++n]=k; ep[k]="(Pitboss)"; eid[k]="-"; ed[k]=$1; et[k]=$2; es[k]=mesc " " $6 }
      END { for (i=1;i<=n;i++) { k=ord[i]; printf "%s %s\t%s\t%s\t%s\t%s\n", ed[k], et[k], ep[k], eid[k], (es[k]==""?"-":es[k]), (k in rs ? rs[k] : "-") } }' | sort -r > "$WORK/crash_events.tsv"
    # 18.8: Ereignisse vor dem Fensterbeginn verwerfen (Dateiauswahl nach Aenderungszeit genuegt nicht); ohne lesbaren Zeitstempel bleiben sie
    _ws=$(fmtdate "$WIN_START"); awk -F'\t' -v ws="$_ws" '{ ts=$1; if (ts ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]/ && substr(ts,1,16) < substr(ws,1,16)) next; print }' "$WORK/crash_events.tsv" > "$WORK/crash_events_win.tsv"; mv "$WORK/crash_events_win.tsv" "$WORK/crash_events.tsv"
    # Logzeilen fuer die Fundstellen-Zeile ebenfalls auf das Fenster begrenzen (18.11); Zeilen ohne lesbares Datum bleiben
    WS="$_ws" perl -e 'my %M=(Jan=>"01",Feb=>"02",Mar=>"03",Apr=>"04",May=>"05",Jun=>"06",Jul=>"07",Aug=>"08",Sep=>"09",Oct=>"10",Nov=>"11",Dec=>"12"); my @t=localtime; my $cy=$t[5]+1900; my $ws=substr($ENV{WS},0,16);
      while (<STDIN>) { my $k="";
        if (/^([A-Z][a-z][a-z]) +(\d+) (\d\d:\d\d)/) { $k=sprintf("%04d-%s-%02d %s",$cy,$M{$1},$2,$3) } elsif (m{(\d\d)/(\d\d)/(\d\d\d\d):(\d\d:\d\d)}) { $k="$3-$1-$2 $4" }
        if (/^\[([A-Z][a-z][a-z]) ([A-Z][a-z][a-z]) +(\d+) (\d\d:\d\d):\d\d(?:\.\d+)? (\d\d\d\d)\]/) { $k=sprintf("%04d-%s-%02d %s",$5,$M{$2},$3,$4) }
        next if $k ne "" && $k lt $ws; print }' < "$WORK/crash_lines.txt" > "$WORK/crash_lines_win.txt"; mv "$WORK/crash_lines_win.txt" "$WORK/crash_lines.txt"
    NCR=$(grep -c . "$WORK/crash_events.tsv")
    # Core-Verzeichnisse im Fenster (auch ohne Logzeile, etwa nach Rotation)
    # Core-Belege: Verzeichnisse /var/core/<n> (aelteres Muster) und Dateien /var/core/<proc>-<pid> (Standardmuster %N-%P)
    if [ "$MODE" = online ]; then CORED=$(find /var/core -mindepth 1 -maxdepth 1 \( -type d -o -type f \) -mmin -"$MINS" 2>/dev/null | grep -v '/bounds$' | sort)
    elif [ -f "$MANIFEST" ]; then CORED=$(awk -F'\t' -v s="$(( NOW - MINS*60 ))" '$1 ~ /^\/var\/core\/[^\/]+$/ && $1 !~ /\/bounds$/ && $7 >= s { print $1 }' "$MANIFEST" | sort); else CORED=""; fi
    NCORED=$(echo "$CORED" | grep -c .)
    # Core-Datei ohne Logzeile ist selbst ein Ereignis (Logrotation, nicht ueberwachter Prozess)
    : > "$WORK/core_boot.txt"; : > "$WORK/core_old.txt"
    echo "$CORED" | grep . | while IFS= read -r _cf; do _cb=$(basename "$_cf"); _cb=${_cb%.gz}; _cb=${_cb%.bz2}; _cb=${_cb%.xz}
      _cm=$( [ "$MODE" = online ] && mtime_of "$_cf" || awk -F'\t' -v f="$_cf" '$1==f {print $7}' "$MANIFEST" 2>/dev/null); _cm=${_cm:-0}
      # 18.12: nummeriertes Verzeichnis mit Inhalt nach der neuesten Datei datieren (der Boot fasst das Verzeichnis selbst an)
      if [ "$MODE" = online ] && [ -d "$_cf" ]; then _cmf=$(find "$_cf" -type f 2>/dev/null | while read -r _ff; do mtime_of "$_ff"; done | sort -n | tail -1); [ -n "$_cmf" ] && _cm=$_cmf
      elif [ "$MODE" != online ]; then _cmf=$(awk -F'\t' -v d="$_cf/" 'index($1,d)==1 { print $7 }' "$MANIFEST" 2>/dev/null | sort -n | tail -1); [ -n "$_cmf" ] && _cm=$_cmf; fi
      if [ "$_cm" -gt 0 ] && [ "$_cm" -lt "$WIN_START" ]; then echo "$_cf" >> "$WORK/core_old.txt"; continue; fi
      _ct="$(fmtdate "$_cm" | sed 's/ [0-9:]*$//') $(fmtdate "$_cm" | awk '{print $2}'):00"
      if echo "$_cb" | grep -qE '^[0-9]+$'; then
        # nummeriertes Verzeichnis: Prozess unbekannt; leer und kurz nach dem Boot = Boot-Nachlauf
        _empty=1; if [ "$MODE" = online ]; then [ -d "$_cf" ] && [ -n "$(ls -A "$_cf" 2>/dev/null)" ] && _empty=0; else awk -F'\t' -v d="$_cf/" 'index($1,d)==1 { f=1 } END { exit f ? 0 : 1 }' "$MANIFEST" 2>/dev/null && _empty=0; fi
        _sb=$(( _cm - ${BOOT:-0} ))
        if [ "$_empty" -eq 1 ] && [ "$_sb" -ge -120 ] && [ "$_sb" -le 900 ] && [ "${CORE_BOOT_LEVEL:-info}" != yellow ]; then printf '%s\t%s\t%s\n' "$_cf" "$_ct" "$(( (_sb < 0 ? 0 : _sb) / 60))" >> "$WORK/core_boot.txt"; continue; fi
        _de=$( [ "$_empty" -eq 1 ] && msg TRACE_CRASH_DIR_EMPTY_FRAG ); printf '%s\t%s\t-\t%s\t-\n' "$_ct" "$(msg TRACE_CRASH_PROC_UNKNOWN)" "$(msg TRACE_CRASH_DIR_EVENT_FRAG "$_cf" "$_de" "$((_sb / 60))")" >> "$WORK/crash_events.tsv"; continue
      fi
      _cp=${_cb%-*}; _cpid=${_cb##*-}; echo "$_cpid" | grep -qE '^[0-9]+$' || { _cp="$_cb"; _cpid="-"; }
      grep -q "	$_cp	$_cpid	" "$WORK/crash_events.tsv" 2>/dev/null && continue
      printf '%s\t%s\t%s\t%s\t-\n' "$_ct" "$_cp" "$_cpid" "$(msg TRACE_CRASH_CORE_NOLOG_FRAG)" >> "$WORK/crash_events.tsv"; done
    sort -r "$WORK/crash_events.tsv" -o "$WORK/crash_events.tsv"; NCR=$(grep -c . "$WORK/crash_events.tsv")
    # Boot-Cores (INFO) sind keine Belege: aus Liste und Zaehler nehmen; der Gelb-Block oeffnet nur mit Ereignissen
    if [ -s "$WORK/core_boot.txt" ]; then cut -f1 "$WORK/core_boot.txt" > "$WORK/core_boot_paths.txt"; CORED=$(echo "$CORED" | grep -vxF -f "$WORK/core_boot_paths.txt"); fi
    if [ -s "$WORK/core_old.txt" ]; then CORED=$(echo "$CORED" | grep -vxF -f "$WORK/core_old.txt"); fi
    NCORED=$(echo "$CORED" | grep -c .)
    if [ "$NCR" -gt 0 ]; then
      TRACES=1
      _nsa=$(awk -F'\t' '$2=="nsaaad"' "$WORK/crash_events.tsv" | grep -c .); _htd=$(awk -F'\t' '$2=="httpd"' "$WORK/crash_events.tsv" | grep -c .); _ppe=$(awk -F'\t' '$2 ~ /^nsppe|^NSPPE/' "$WORK/crash_events.tsv" | grep -c .)
      _ddt=0; catns $NSLOGS | grep -aqE "$DTLS_FAIL_RE" && _ddt=1
      # Haeufung: je Prozess Ereignisse in 24 h (Fenster) und an verschiedenen Tagen (kumulierte Datei)
      _max24=$(awk -F'\t' '{ split($1,a," "); c[$2 SUBSEP a[1]]++ } END { m=0; for (k in c) if (c[k]>m) m=c[k]; print m+0 }' "$WORK/crash_events.tsv")
      _nsa24=$(awk -F'\t' '$2=="nsaaad" { split($1,a," "); c[a[1]]++ } END { m=0; for (k in c) if (c[k]>m) m=c[k]; print m+0 }' "$WORK/crash_events.tsv")
      CUMC="$(dirname "${OUTFILE:-.}")/ns_quickcheck_observed_crashes.tsv"; _days3=""
      awk -F'\t' '{ split($1,a," "); print $2 "\t" a[1] }' "$WORK/crash_events.tsv" > "$WORK/crash_days.tsv"
      if [ -f "$CUMC" ]; then _days3=$(grep -v '^#' "$CUMC" | cat - "$WORK/crash_days.tsv" | sort -u | awk -F'\t' '{ d[$1]++ } END { for (p in d) if (d[p] >= 3) printf "%s ", p }'); fi
      # Korrelation: SAML-Anfrage oder externer Management-Request in den 120 s vor einem nsaaad-/httpd-Absturz
      _trig=""
      while IFS="$(printf '\t')" read -r _ct _cp _cpid _rest; do
        case "$_cp" in nsaaad|httpd) ;; *) continue ;; esac
        _ce=$(perl -MTime::Local -e 'my ($d,$t)=split / /,$ARGV[0]; my ($y,$m,$dd)=split /-/,$d; my ($H,$Mi,$S)=split /:/,$t; print timelocal($S,$Mi,$H,$dd,$m-1,$y)' "$_ct" 2>/dev/null); [ -n "$_ce" ] || continue
        # Zeilen der 120 s vor dem Ereignis: Syslog-Zeit (nsaaad: SAML-Zeilen in ns.log) bzw. Apache-Zeit (httpd: Management-Access-Log)
        if [ "$_cp" = nsaaad ]; then
          _hit=$(catns $NSLOGS | grep -aE 'SAML|AssertionConsumerService|SAMLResponse' | before_syslog "$_ce" 120 | grep -oE 'Client_ip [0-9.]+|from [0-9.]+' | cut -d' ' -f2 | grep -v '^$' | sort | uniq -c | sort -rn | head -1 | sed 's/^ *[0-9]* //')
        else
          _hit=$(catlogs $MGMTLOGS | before_apache "$_ce" 120 | cut -d' ' -f1 | sort -u | while read -r _mi; do is_internal_ip "$_mi" || echo "$_mi"; done | head -1)
        fi
        [ -n "$_hit" ] && { _trig="$_trig$(msg TRACE_CRASH_TRIG_FRAG "$_cp" "$_cpid" "$_hit") "; ip_note crash_trigger "$_hit" 1 "$(msg ADDR_SRC_CRASH_TRIGGER "$_cp")"; }
      done < "$WORK/crash_events.tsv"
      _hd=$(msg TRACE_CRASH_HEAD "$NCR" "$( [ "$NCORED" -gt 0 ] && msg TRACE_CRASH_CORES_FRAG "$NCORED" )")
      _why=""
      [ "$_nsa" -gt 0 ] && [ "$SAML" -eq 1 ] && [ "$VULN9" -eq 1 ] && _why="$(msg TRACE_CRASH_WHY_SAML_VULN)"
      [ -z "$_why" ] && [ "$_nsa24" -ge 2 ] && [ "$SAML" -eq 1 ] && _why="$(msg TRACE_CRASH_WHY_NSAAAD_REPEAT "$_nsa24")"
      [ -z "$_why" ] && [ "$_htd" -gt 0 ] && [ "$VULN63" -eq 1 ] && _why="$(msg TRACE_CRASH_WHY_HTTPD_VULN)"
      [ -z "$_why" ] && [ "$_ppe" -gt 0 ] && [ "$_ddt" -eq 1 ] && _why="$(msg TRACE_CRASH_WHY_PPE_DTLS)"
      [ -z "$_why" ] && [ "$_max24" -ge 3 ] && _why="$(msg TRACE_CRASH_WHY_SAME_DAY "$_max24")"
      [ -z "$_why" ] && [ -n "$_days3" ] && _why="$(msg TRACE_CRASH_WHY_THREE_DAYS "$_days3")"
      [ -z "$_why" ] && [ -n "$_trig" ] && _why="$(msg TRACE_CRASH_WHY_TRIGGER "$_trig")"
      if [ -n "$_why" ]; then flag_red "$(msg TRACE_CRASH_RED "$_hd" "$_why")"
      else flag_yel "$(msg TRACE_CRASH_YEL "$_hd" "$( [ "$_nsa" -gt 0 ] && [ "$SAML" -eq 1 ] && msg TRACE_CRASH_NSAAAD_SAML_FRAG )" "$( [ "$_htd" -gt 0 ] && msg TRACE_CRASH_HTTPD_FRAG )")"; fi
      [ -n "$_trig" ] && [ -n "$_why" ] && out "          | $(msg TRACE_CRASH_TRIGGER_DET "$_trig")" 1
      # kumulierte Absturzdatei je Appliance: Prozess TAB Tag, fuer die Wiederholung ueber Tage
      if [ -n "${OUTFILE:-}" ] && [ "$NO_OUT" -eq 0 ]; then { [ -f "$CUMC" ] && grep -v '^#' "$CUMC"; awk -F'\t' '{ split($1,a," "); print $2 "\t" a[1] }' "$WORK/crash_events.tsv"; } | sort -u > "$WORK/cumc.tmp"; { echo "$(msg TRACE_CRASHFILE_HEAD)"; cat "$WORK/cumc.tmp"; } > "$CUMC"; chmod 600 "$CUMC" 2>/dev/null; fi
      out "          | $(msg TRACE_CRASH_EVENTS_DET)" 1
      awk -F'\t' -v cores="$(echo "$CORED" | tr '\n' ' ')" -v mrow="$(msg_raw TRACE_CRASH_EVENT_ROW)" -v mcore="$(msg_raw TRACE_CRASH_EVENT_CORE_FRAG)" 'function m(t,a,b,c,d,e,f) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); return t } { c=""; n=split(cores, a, " "); for (i=1;i<=n;i++) { b=a[i]; sub(/\.(gz|bz2|xz)$/, "", b); if (b ~ ("/" $2 "-" $3 "$")) c=m(mcore, a[i]) } if ($3=="-") printf "%s  %s  %s\n", $1, $2, $4; else print m(mrow, $1, $2, $3, $4, $5, c) }' "$WORK/crash_events.tsv" | show 10 1
      [ "$NCORED" -gt 0 ] && { out "          | $(msg TRACE_CRASH_CORES_DET)" 1; echo "$CORED" | show 10 1; }
      _cld=$(log_lines_in "$WORK/crash_lines.txt" $NSLOGS); [ "$NCR" -gt 0 ] && [ -n "$_cld" ] && out "          | $(msg TRACE_LOG_DET "$_cld")" 1
      out "          | $(msg TRACE_CRASH_WHAT_DET)" 1
      out "          | $(msg TRACE_CRASH_TODO_DET)" 1
    else grn "$(msg TRACE_CRASH_NONE_OK)"; fi
    [ -s "$WORK/core_boot.txt" ] && while IFS="$(printf '\t')" read -r _cf _ct _mn; do inf "$(msg TRACE_CORE_BOOT "$_cf" "$_ct" "$_mn" "$_cf")" 1; done < "$WORK/core_boot.txt"
    [ -s "$WORK/core_old.txt" ] && inf "$(msg TRACE_CORE_OLD_INFO "$(tr '\n' ' ' < "$WORK/core_old.txt")")" 1
    NCRASH=${NCR:-0}
    # Kernel: Panic/Trap und Speicherdruck
    if [ -n "${KERNEL_PANIC_RE:-}" ]; then _kp=$(catns $NSLOGS | grep -aE "$KERNEL_PANIC_RE" | grep -c .); [ "$_kp" -gt 0 ] && { TRACES=1; flag_red "$(msg TRACE_KERNEL_PANIC_RED "$_kp")"; catns $NSLOGS | grep -aE "$KERNEL_PANIC_RE" | tail -3 | show 3 1; }; fi
    if [ -n "${KERNEL_MEM_RE:-}" ]; then _km=$(catns $NSLOGS | grep -aE "$KERNEL_MEM_RE" | grep -c .); [ "$_km" -gt 0 ] && { TRACES=1; flag_yel "$(msg TRACE_KERNEL_MEM_YEL "$_km")"; catns $NSLOGS | grep -aE "$KERNEL_MEM_RE" | tail -3 | show 3 1; }; fi
    # Neustart ohne reboot/shutdown im Audit-Log (Panic, Watchdog, Stromverlust oder Angreifer)
    if [ -n "${BOOT:-}" ] && [ "$BOOT" -gt 0 ] && [ "$((NOW - BOOT))" -le "$((HOURS * 3600))" ]; then
      # nur bewertbar, wenn Logzeilen aus der Zeit vor dem Boot vorliegen (sonst fehlt die Vorgeschichte, keine Aussage)
      _pre=$(catns $NSLOGS | before_syslog "$BOOT" 86400 | grep -c .)
      _rb=$(catns $NSLOGS | before_syslog "$BOOT" 3600 | grep -aiE 'CMD_EXECUTED.*(reboot|shutdown|"reboot"|restart)|SHELL shell_command=(reboot|shutdown)|shutdown\[[0-9]+\]: (reboot|halt)|syslogd: exiting on signal 15' | grep -c .); [ "$_pre" -eq 0 ] && _rb=1
      [ "$_rb" -eq 0 ] && { TRACES=1; flag_yel "$(msg TRACE_REBOOT_UNEXPLAINED_YEL "$(fmtdate "$BOOT")")"; }
    fi
    # altes, weites Muster: Treffer nur dort = unbekanntes Format, einsenden
    if [ -n "${NSAAAD_CRASH_LEGACY_RE:-}" ]; then
      _leg=$(catns $NSLOGS | grep -aiE "$NSAAAD_CRASH_LEGACY_RE" | grep -avE "$PITBOSS_RE|$KERNEL_EXIT_RE" | grep -c .)
      [ "$_leg" -gt 0 ] && inf "$(msg TRACE_NSAAAD_UNKNOWN_FORMAT "$_leg" "$BUILD")" 1
    fi
  elif [ -n "${NSAAAD_CRASH_RE:-}" ]; then
    # Rueckfall fuer Regeldateien vor 2026-10-27
    SC=$(catns $NSLOGS | grep -aiE "$NSAAAD_CRASH_RE" | sort -u); NSC=$(echo "$SC" | grep -c .)
    if [ "$NSC" -gt 0 ]; then TRACES=1; flag_yel "$(msg TRACE_NSAAAD_LEGACY_YEL "$NSC" "$RULES_VERSION")"; echo "$SC" | tail -5 | show 5 1
    else grn "$(msg TRACE_NSAAAD_LEGACY_NONE_OK)"; fi
  else inf "$(msg TRACE_CRASH_RULES_MISSING "$RULES_VERSION")" 1; fi
  # --- CPU-Momentaufnahmen (nsprofmon_mgmt.pl): verdaechtige Prozesse mit Zeitstempel, Block 5 sieht nur den Moment des Laufs
  if [ -s "$NSPROF_FILE" ] && [ -n "${SUSPECT_PROC_RE:-}" ]; then
    _sp=$(grep -aE "$SUSPECT_PROC_RE" "$NSPROF_FILE" | grep -av 'ns_quickcheck' | sort -u); _nsp=$(echo "$_sp" | grep -c .)
    if [ "$_nsp" -gt 0 ]; then TRACES=1; flag_yel "$(msg TRACE_NSPROF_SUSPECT_YEL "$_nsp")"; echo "$_sp" | tail -5 | show 5 1
    else grn "$(msg TRACE_NSPROF_NONE_OK)"; fi
  fi
prof_mark b4-crash
# Dropper-Transportpfade je Quell-IP (DROPPER_PATH_RE): legitime Downloads, aber im Angriffskontext relevant
if [ -z "$ACCLOGS" ]; then inf "$(msg TRACE_NO_ACCESSLOG "${HOURS}")" 1; fi
if [ -n "$DROPPER_PATH_RE" ] && [ -n "$ACCLOGS" ]; then
  catlogs $ACCLOGS | grep -aE "\"(GET|POST) [^\"]*($DROPPER_PATH_RE)" | awk '{print $1}' | sort | uniq -c | sort -rn > "$WORK/drop.txt"
  if [ -s "$WORK/drop.txt" ]; then
    NDROP=$(grep -c . "$WORK/drop.txt"); DROP_RED=0
    while read -r _cnt _ip; do ip_note dropper_requester "$_ip" "$_cnt" "$(msg ADDR_SRC_DROPPER)"; done < "$WORK/drop.txt"
    if [ "${NINJ:-0}" -gt 0 ]; then
      while read -r cnt ip; do printf '%s\n' "$INJ" | grep -qF -- "$ip" && DROP_RED=1; done < "$WORK/drop.txt"
    fi
    # Sperrliste: je Adresse Datum des letzten Requests; gesperrt vor dem letzten Request = abgedeckt (ORANGE),
    # gesperrt aber Requests danach = Sperre greift nicht (seit 18.21 im eigenen Block nach den Spuren, ueber alle Quellen);
    # nicht gesperrt = Bewertung wie bisher
    # vertraute Adressen: aus dem Befund heraus, in den [TRUST]-Block
    awk -v t="$(cut -f1 "$TRUSTED_TAB" | tr '\n' ' ')" 'BEGIN { n=split(t, a, " ") } { keep=1; for (i=1;i<=n;i++) { ip=a[i]; sub(/\/.*/, "", ip); if ($2==ip) keep=0 } if (keep) print }' "$WORK/drop.txt" > "$WORK/drop2.txt" && mv "$WORK/drop2.txt" "$WORK/drop.txt"
    DROP_COV=""; DROP_LEAK=""; DROP_OPENLIST=""; DROP_NODATE=""; DROP_COVD=""; DROP_LEAKD=""
    while read -r _cnt _ip; do
      if [ "$BLOCKED_N" -gt 0 ] && [ -n "$(blocked_info "$_ip")" ]; then
        _last=$(catlogs $ACCLOGS | grep -aE "^$_ip " | grep -aE "\"(GET|POST) [^\"]*($DROPPER_PATH_RE)" | tail -1); _d=$(log_date "$_last")
        if [ -z "$_d" ]; then DROP_OPENLIST="$DROP_OPENLIST$_ip "; DROP_NODATE="$DROP_NODATE$_ip "
        elif blocked_covers "$_ip" "$_d"; then DROP_COV="$DROP_COV$_ip "; DROP_COVD="$DROP_COVD$_ip=$_d "
        elif [ -z "$(echo "$(blocked_info "$_ip")" | cut -d'|' -f2)" ]; then DROP_OPENLIST="$DROP_OPENLIST$_ip "
        else DROP_LEAK="$DROP_LEAK$_ip "; DROP_LEAKD="$DROP_LEAKD$_ip=$_d:$_cnt "; fi
      else DROP_OPENLIST="$DROP_OPENLIST$_ip "; fi
    done < "$WORK/drop.txt"
    if [ -n "$DROP_COV" ]; then
      flag_org "$(msg TRACE_DROP_COVERED_ORG)"
      for _ip in $DROP_COV; do _ld=$(echo "$DROP_COVD" | tr ' ' '\n' | grep "^$_ip=" | cut -d= -f2); out "$(msg TRACE_DROP_COVERED_DET "          | $_ip" "$(blocked_tag "$_ip" | sed 's/^ (//; s/)$//')" "$_ld" "$(awk -v i="$_ip" '$2==i {print $1}' "$WORK/drop.txt")")" 1; done
      out "          | $(msg TRACE_DROP_COVERED_TODO_DET)" 1
    fi
    [ -n "$DROP_NODATE" ] && out "          | $(msg TRACE_DROP_NODATE_DET "$DROP_NODATE")" 1
    if [ -n "$DROP_OPENLIST" ]; then
    # Dropper-Suche: je nicht gesperrter Adresse die angefragten Paketnamen; mehr als zwei verschiedene oder ein Query-String mit Kommandozeichen = kein Client
    catlogs $ACCLOGS | grep -aE "\"(GET|POST) [^\"]*($DROPPER_PATH_RE)" | awk '{ for (i=1;i<=NF;i++) if ($i ~ /^"(GET|POST)$/) { print $1 "\t" $(i+1); break } }' | sort -u > "$WORK/droppaths.txt"
    DROP_HUNT=$(awk -F'\t' -v open=" $DROP_OPENLIST" 'index(open, " " $1 " ")==0 { next } { p=$2; q=""; if (index(p,"?")) { q=substr(p,index(p,"?")+1); p=substr(p,1,index(p,"?")-1) } sub(/.*\//,"",p); n[$1 SUBSEP p]=1
      if (q ~ /echo|%20|\$|;|\||`|%24|%3B|%7C/) bad[$1]=1 }
      END { for (k in n) { split(k, a, SUBSEP); c[a[1]]++ } for (ip in c) if (c[ip] > 2 || (ip in bad)) printf "%s ", ip }' "$WORK/droppaths.txt")
    if [ -n "$DROP_HUNT" ]; then DROP_RED=1; fi
    NOPEN_IP=$(echo "$DROP_OPENLIST" | wc -w | tr -d ' ')
    if [ "$DROP_RED" -eq 1 ]; then TRACES=1; flag_red "$(msg TRACE_DROP_HUNT_RED)"
      [ -n "$DROP_HUNT" ] && out "          | $(msg TRACE_DROP_HUNT_DET "$DROP_HUNT")" 1
    else flag_yel "$(msg TRACE_DROP_YEL "$NOPEN_IP")"; fi
    _dfirst=$(catlogs $ACCLOGS | grep -aE "\"(GET|POST) [^\"]*($DROPPER_PATH_RE)" | grep -oE '\[[0-9]+/[A-Za-z]+/[0-9]+:[0-9:]+' | sort | head -1 | tr -d '['); _dlast=$(catlogs $ACCLOGS | grep -aE "\"(GET|POST) [^\"]*($DROPPER_PATH_RE)" | grep -oE '\[[0-9]+/[A-Za-z]+/[0-9]+:[0-9:]+' | sort | tail -1 | tr -d '[')
    out "          | $(msg TRACE_WHEN_DET "${_dfirst:-?}" "${_dlast:-?}")" 1
    _lh=$(log_hits "\"(GET|POST) [^\"]*($DROPPER_PATH_RE)" $ACCLOGS); out "          | $(msg TRACE_LOG_DET "$_lh")" 1
    for _ip in $DROP_OPENLIST; do
      _cnt=$(awk -v i="$_ip" '$2==i {print $1}' "$WORK/drop.txt"); _bi=$(blocked_info "$_ip"); _bl="$(msg TRACE_NO)"; [ -n "$_bi" ] && { _s=$(echo "$_bi" | cut -d'|' -f2); if [ -n "$_s" ]; then _bl="$(msg TRACE_YES)$(msg TRACE_BLOCKED_SINCE_FRAG "$_s")"; else _bl="ja$(msg TRACE_BLOCKED_NODATE_FRAG)"; fi; }
      _rs=$(ioc_src_raw ip "$_ip"); _rl="$(msg TRACE_NO)"; [ -n "$_rs" ] && _rl="$(msg TRACE_RULES_YES_FRAG "$_rs")"
      _hunt="$(msg TRACE_NO)"; case " $DROP_HUNT" in *" $_ip "*) _hunt="$(msg TRACE_YES)" ;; esac
      out "          | $(msg TRACE_DROP_ADDR_DET "$_ip" "$_cnt" "$_hunt" "$_bl" "$_rl")$(expired_tag "$_ip")" 1
    done
    [ "$(grep -c . "$WORK/drop.txt")" -gt 1 ] && out "          | $(msg TRACE_NETS_DET "$(net24_summary < "$WORK/drop.txt")")" 1
    if [ -n "$DROP_HUNT" ]; then out "          | $(msg TRACE_DROP_RESULT_HUNT_DET)" 1
    else out "          | $(msg TRACE_DROP_RESULT_OPEN_DET)" 1; fi
    _z=1
    [ -n "$DROP_HUNT" ] && { out "          | $(msg TRACE_DROP_TODO_BLOCK_DET "$_z")" 1; _z=$((_z+1)); out "          |$(msg TRACE_DROP_TODO_FIELD_DET " $_z")" 1; _z=$((_z+1)); }
    [ -z "$DROP_HUNT" ] && { out "          | $(msg TRACE_DROP_TODO_CHECK_DET "$_z")" 1; _z=$((_z+1)); }
    out "          |$(msg TRACE_DROP_TODO_PATHS_DET " $_z")" 1
    catlogs $ACCLOGS | grep -aE "\"(GET|POST) [^\"]*($DROPPER_PATH_RE)" | awk -v open=" $DROP_OPENLIST" 'index(open, " " $1 " ")==0 { next } { for (i=1;i<=NF;i++) if ($i ~ /^"(GET|POST)$/) { print $1 "  " $(i+1); break } }' | sort | uniq -c | sort -rn | awk '{print $2"  "$3"  ("$1"x)"}' | show 8 1
    fi
  fi
fi
  if catns $NSLOGS | grep -aqE "$DTLS_FAIL_RE" && catns $NSLOGS | grep -aqE "$PPE_CRASH_RE"; then
    TRACES=1; flag_red "$(msg TRACE_DTLS_PPE_RED)"
    out "          | $(msg TRACE_LOG_DET "$(log_hits "$DTLS_FAIL_RE|$PPE_CRASH_RE" $NSLOGS)")" 1
  fi
  prof_mark b4-dropper
  # --- Webserver-Fehlerlog: (a) Interpreter-Fehler, (b) Sondierung von Webshell-Namen, (c) Client ausserhalb 127.0.0.x
  if [ -z "$ERRLOGS" ]; then inf "$(msg TRACE_NO_ERRLOG "${HOURS}")" 1
  elif [ -z "${HTTPERR_EXEC_RE:-}" ] || [ -z "${HTTPERR_PROBE_RE:-}" ]; then inf "$(msg TRACE_ERRLOG_RULES_MISSING "$RULES_VERSION" "$RULES_MIN")" 1
  else
    HX=$(catlogs $ERRLOGS | grep -aE "$HTTPERR_EXEC_RE" | grep -avE '/netscaler/ns_gui/admin_ui/|/var/netscaler/gui/admin_ui/' | sort | uniq -c | sort -rn | head -30)
    NHX=$(echo "$HX" | grep -c .)
    if [ "$NHX" -gt 0 ]; then TRACES=1; flag_red "$(msg TRACE_HTTPERR_EXEC_RED "$NHX")"
      echo "$HX" | awk '{ c=$1; $1=""; sub(/^ /,""); print $0 "  (" c "x)" }' | show 8 1
      out "          | $(msg TRACE_LOG_DET "$(log_hits "$HTTPERR_EXEC_RE" $ERRLOGS)")" 1
      out "          | $(msg TRACE_HTTPERR_EXEC_RESULT_DET)" 1
      out "          | $(msg TRACE_HTTPERR_EXEC_TODO_DET)" 1
    else grn "$(msg TRACE_HTTPERR_EXEC_NONE_OK)"; fi
    # PHP-Speicher- und Fatal-Muster im Management-Portal (CTX697263), auch im admin_ui; Heuristik mit Schwelle
    PHP_ANOM=0
    if [ -n "${HTTPERR_PHP_ANOMALY_RE:-}" ]; then
      catlogs $ERRLOGS | grep -aE "$HTTPERR_PHP_ANOMALY_RE" > "$WORK/php_anom.txt"; PHP_ANOM=$(grep -c . "$WORK/php_anom.txt")
      if [ "$PHP_ANOM" -ge "${PHP_ANOMALY_MIN:-3}" ]; then
        _pa1=$(log_date "$(head -1 "$WORK/php_anom.txt")"); _pa2=$(log_date "$(tail -1 "$WORK/php_anom.txt")")
        if [ "$VULN63" -eq 1 ]; then flag_yel "$(msg TRACE_PHP_ANOM_VULN_YEL "$PHP_ANOM" "${_pa1:-?}" "${_pa2:-?}")"
        else inf "$(msg TRACE_PHP_ANOM_FIXED "$PHP_ANOM" "${_pa1:-?}" "${_pa2:-?}")" 1; fi
        sort "$WORK/php_anom.txt" | uniq -c | sort -rn | awk '{ c=$1; $1=""; sub(/^ /,""); print $0 "  (" c "x)" }' | show 6 1
        out "          | $(msg TRACE_LOG_DET "$(log_hits "$HTTPERR_PHP_ANOMALY_RE" $ERRLOGS)")" 1
        out "          | $(msg TRACE_PHP_ANOM_RESULT_DET)" 1
        [ "$VULN63" -eq 1 ] && out "          | $(msg TRACE_PHP_ANOM_TODO_DET)" 1
      else grn "$(msg TRACE_PHP_ANOM_NONE_OK "${PHP_ANOMALY_MIN:-3}")"; fi
    else inf "$(msg TRACE_PHP_ANOM_RULE_MISSING "$RULES_VERSION" "$RULES_MIN")" 1; fi
    # Sondierung: Webshell-Namen aus der Regel plus Dateinamen aus PAYLOAD_PATHS
    PN=$(for _p in $PAYLOAD_PATHS; do basename "$_p"; done | sort -u | sed 's/[.[\*^$]/\\&/g' | tr '\n' '|' | sed 's/|$//')
    PROBE_RE="$HTTPERR_PROBE_RE"; [ -n "$PN" ] && PROBE_RE="$HTTPERR_PROBE_RE|File does not exist: .*/($PN)$"
    # Webshell-Pfad mit Status 200 im Access-Log: die Datei hat geantwortet
    if [ -n "$ACCLOGS" ]; then
      WS200=$(catlogs $ACCLOGS | grep -aE "\"(GET|POST) [^\" ]*(/\.ctxs[^/ \"?]*|/\.local_journal|/\.slap[^/ \"?]*|/\.nsmon|/\.ux$( [ -n "$PN" ] && echo "|/($PN)"))([ ?\"][^\"]*)? HTTP/[0-9.]+\" 200 " | sort | uniq -c | sort -rn | head -10)
      if [ -n "$WS200" ]; then TRACES=1; COMPROMISE=1; flag_red "$(msg TRACE_WEBSHELL_200_RED)"
        echo "$WS200" | awk '{ c=$1; $1=""; sub(/^ /,""); print $0 "  (" c "x)" }' | LINE_MAX=0 show 10 1
        echo "$WS200" | awk '{print $2}' | sort -u | while read -r _ip; do ip_note webshell_hit "$_ip" 1 "$(msg ADDR_SRC_WEBSHELL_200)"; done
        out "          | $(msg TRACE_WEBSHELL_200_TODO_DET)" 1; fi
    fi
    HP=$(catlogs $ERRLOGS | grep -aE "$PROBE_RE" | grep -oE 'File does not exist: [^ ]+' | sed 's/^File does not exist: //' | sort | uniq -c | sort -rn)
    NHP=$(echo "$HP" | grep -c .)
    if [ "$NHP" -gt 0 ]; then
      HPL=$(catlogs $ERRLOGS | grep -aE "$PROBE_RE"); NPROBE=$(echo "$HPL" | grep -c .)
      # Zeitspanne chronologisch: Apache-Zeilen beginnen mit "[Thu Oct 23 ...]", Textsortierung ist keine Zeitsortierung
      _pdates=$(echo "$HPL" | while IFS= read -r _hl; do log_date "$_hl"; done | grep -E '^[0-9]{4}-' | sort); _pd1=$(echo "$_pdates" | head -1); _pd2=$(echo "$_pdates" | tail -1)
      # Quellen: dieselben Pfade im Access-Log (Client-Adresse dort), je Adresse Anzahl, Sperrstatus
      PSRC=""
      if [ -n "$ACCLOGS" ]; then
        _paths=$(echo "$HP" | awk '{print $2}' | sed 's#^/var/netscaler/logon#/logon#; s#^/netscaler/ns_gui#/#; s#^/var/netscaler/gui#/#' | sed 's/[.[\*^$]/\\&/g' | tr '\n' '|' | sed 's/|$//')
        [ -n "$_paths" ] && PSRC=$(catlogs $ACCLOGS | grep -aE "\"(GET|POST) [^\" ]*($_paths)" | awk '{print $1}' | sort | uniq -c | sort -rn | head -20)
        PSRC=$(echo "$PSRC" | while read -r _c _ip; do [ -n "$_ip" ] || continue; if is_trusted_ip "$_ip"; then ip_note webshell_probe "$_ip" "$_c" "$(msg ADDR_SRC_WEBSHELL_PROBE_TRUSTED)"; else echo "$_c $_ip"; fi; done)
      fi
      _lvl="${PROBE_LEVEL:-yellow}"
      if [ "$_lvl" = "info" ]; then inf "$(msg TRACE_PROBE "$NPROBE" "$NHP")" 1
      else flag_yel "$(msg TRACE_PROBE_YEL "$NPROBE" "$NHP")"; fi
      echo "$HP" | awk '{ print $2 "  (" $1 "x)" }' | show 10 1
      out "          | $(msg TRACE_WHEN_DET "${_pd1:-?}" "${_pd2:-?}")" 1
      out "          | $(msg TRACE_LOG_DET "$(log_hits "$PROBE_RE" $ERRLOGS)")" 1
      out "          | $(msg TRACE_PROBE_NOTE_DET)" 1
      if [ -n "$PSRC" ]; then
        echo "$PSRC" | while read -r _c _ip; do [ -n "$_ip" ] || continue; ip_note webshell_probe "$_ip" "$_c" "$(msg ADDR_SRC_WEBSHELL_PROBE)"; out "          | $(msg TRACE_PROBE_SRC_DET "$_ip" "$_c" "$(blocked_tag "$_ip")")" 1; done
        [ "$(echo "$PSRC" | grep -c .)" -gt 1 ] && out "          | $(msg TRACE_NETS_DET "$(echo "$PSRC" | net24_summary)")" 1
        _withsrc=$(echo "$PSRC" | awk '{ s+=$1 } END { print s+0 }'); [ "$NPROBE" -gt "$_withsrc" ] && out "$(msg TRACE_PROBE_NO_SRC_DET "          | $((NPROBE - _withsrc))")" 1
      else out "          | $(msg TRACE_PROBE_SRC_UNKNOWN_DET)" 1; fi
      out "          | $(msg TRACE_PROBE_RESULT_DET)" 1
      out "          | $(msg TRACE_PROBE_TODO_DET)" 1
    else grn "$(msg TRACE_PROBE_NONE_OK)"; fi
    # Client ausserhalb 127.0.0.x: direkter Zugriff am Gateway vorbei
    HC=$(catlogs $ERRLOGS | grep -aoE '\[client [0-9.]+:' | grep -vE '\[client 127\.0\.0\.' | sed 's/\[client //; s/:$//' | sort | uniq -c | sort -rn | head -10)
    if [ -n "$HC" ]; then flag_yel "$(msg TRACE_WEBSERVER_DIRECT_YEL)"; echo "$HC" | awk '{print $2 " (" $1 "x)"}' | show 8 1
      echo "$HC" | awk '{print $2}' | while read -r _ip; do is_internal_ip "$_ip" || ip_note webserver_direct "$_ip" 1 "$(msg ADDR_SRC_HTTPERR_CLIENT)"; done
      out "          | $(msg TRACE_WEBSERVER_DIRECT_RESULT_DET)" 1
      out "          | $(msg TRACE_WEBSERVER_DIRECT_TODO_DET)" 1; fi
  fi
  prof_mark b4-httperr
  # --- Management-Ebene: Zugriffe auf NITRO und GUI von aussen (httpaccess.log der NSIP)
  if [ -z "$MGMTLOGS" ]; then inf "$(msg TRACE_NO_MGMTLOG "${HOURS}")" 1
  elif [ -z "${MGMT_PATH_RE:-}" ]; then inf "$(msg TRACE_MGMT_RULE_MISSING "$RULES_VERSION" "$RULES_MIN")" 1
  else
    MG=$(catlogs $MGMTLOGS | grep -aE "$MGMT_PATH_RE" | awk '{print $1}' | sort | uniq -c | sort -rn)
    MGX=$(echo "$MG" | while read -r _c _ip; do [ -n "$_ip" ] || continue; is_internal_ip "$_ip" || printf '%s\t%s\n' "$_ip" "$_c"; done)
    if [ -n "$MGX" ]; then
      flag_yel "$(msg TRACE_MGMT_EXTERNAL_YEL)"
      echo "$MGX" | while IFS="$(printf '\t')" read -r _ip _c; do ip_note mgmt_access "$_ip" "$_c" "$(msg ADDR_SRC_MGMT_PATH)"; echo "$(msg TRACE_MGMT_ADDR_FRAG "$_ip" "$_c")$(blocked_tag "$_ip")"; done | show 8 1
      out "          | $(msg TRACE_LOG_DET "$(log_hits "$MGMT_PATH_RE" $MGMTLOGS)")" 1
      out "          | $(msg TRACE_MGMT_EXTERNAL_RESULT_DET)" 1
      out "          | $(msg TRACE_MGMT_EXTERNAL_TODO_DET)" 1
    else grn "$(msg TRACE_MGMT_INTERNAL_OK)"; fi
  fi
  prof_mark b4-mgmt
  # --- Anmeldungen an der Appliance (auth.log): Logins von aussen, Backdoor-Konten, Brute Force
  if [ -z "$AUTHLOGS" ]; then inf "$(msg TRACE_NO_AUTHLOG "${HOURS}")" 1
  elif [ -z "${AUTH_LOGIN_RE:-}" ]; then inf "$(msg TRACE_AUTH_RULES_MISSING "$RULES_VERSION" "$RULES_MIN")" 1
  else
    AL=$(catlogs $AUTHLOGS | grep -aE "$AUTH_LOGIN_RE" | grep -oE 'for [^ ]+ from [0-9.]+|as [^ ]+' | sed 's/^for //; s/^as /console /' | grep -v '#nsinternal#' | sort | uniq -c | sort -rn)
    AF_ALL=$(catlogs $AUTHLOGS | grep -aE "$AUTH_FAIL_RE" | grep -oE 'from [0-9.:]+' | awk '{print $2}' | sort | uniq -c | sort -rn | awk '$1 >= 10 { print $2 "\t" $1 }')
    AF=$(printf '%s\n' "$AF_ALL" | grep -vE '^(127\.|::1	)' | grep .); AF_LO=$(printf '%s\n' "$AF_ALL" | grep -E '^(127\.|::1	)')
    AL_EXT=$(echo "$AL" | awk '{ print $2, $4 }' | while read -r _u _ip; do [ -n "$_ip" ] || continue; is_internal_ip "$_ip" || echo "$(msg TRACE_SSH_USER_FROM_FRAG "$_u" "$_ip")"; done)
    AL_BD=$(echo "$AL" | awk '{print $2}' | grep -E '^(sec_monitor|gw_health)$' | sort -u)
    if [ -n "$AL_BD" ]; then TRACES=1; COMPROMISE=1; flag_red "$(msg TRACE_SSH_BACKDOOR_RED "$(echo "$AL_BD" | tr '\n' ' ')")"; echo "$AL" | grep -E "$(echo "$AL_BD" | tr '\n' '|' | sed 's/|$//')" | show 5 1; fi
    if [ -n "$AL_EXT" ]; then flag_yel "$(msg TRACE_SSH_EXTERNAL_YEL)"; echo "$AL_EXT" | show 8 1
      echo "$AL_EXT" | awk '{print $NF}' | sort -u | while read -r _ip; do ip_note ssh_login_external "$_ip" 1 "$(msg ADDR_SRC_AUTH_ACCEPTED)"; done
      out "          | $(msg TRACE_SSH_EXTERNAL_TODO_DET)" 1; fi
    [ -n "${AF_LO:-}" ] && inf "$(msg TRACE_SSH_FAIL_LOOPBACK_INFO "$(echo "$AF_LO" | awk -F'\t' '{ s=s $1 " (" $2 ") " } END { print s }')")" 1
    if [ -n "$AF" ]; then flag_yel "$(msg TRACE_SSH_BRUTEFORCE_YEL)"; echo "$AF" | while IFS="$(printf '\t')" read -r _ip _c; do msg TRACE_SSH_FAIL_FRAG "$_ip" "$_c"; echo; done | show 8 1
      echo "$AF" | while IFS="$(printf '\t')" read -r _ip _c; do ip_note ssh_bruteforce "$_ip" "$_c" "$(msg ADDR_SRC_AUTH_FAILED)"; done
      out "          | $(msg TRACE_SSH_BRUTEFORCE_TODO_DET)" 1; fi
    [ -n "$AL" ] && [ -z "$AL_EXT" ] && [ -z "$AL_BD" ] && inf "$(msg TRACE_SSH_INTERNAL_ONLY "$(echo "$AL" | awk '{ if ($2=="console") s = s "console:" $3 " (" $1 ") "; else s = s $2 " (" $1 ") " } END { print s }')")" 1
    [ -n "$AL" ] && { catlogs $AUTHLOGS | grep -aE "$AUTH_LOGIN_RE" | grep -v '#nsinternal#' > "$WORK/al_lines.txt"; out "          | $(msg TRACE_LOG_DET "$(log_lines_in "$WORK/al_lines.txt" $AUTHLOGS)")" 1; }
    [ -z "$AL" ] && [ -z "$AF" ] && grn "$(msg TRACE_AUTH_NONE_OK)"
  fi
  # --- Gateway-Anmeldefehler (AAA): je Adresse Takt, Konten, Zeitraum, Erfolg danach; Mensch/Maschine; Treffer = Rot
  prof_mark b4-auth
  if [ -z "${AAA_FAIL_RE:-}" ] || [ -z "${AAA_OK_RE:-}" ]; then inf "$(msg AAA_RULES_MISSING "$RULES_VERSION" "$RULES_MIN")" 1
  elif [ -n "$NSLOGS" ]; then
    catns $NSLOGS | grep -aE "$AAA_FAIL_RE|$AAA_OK_RE${AAA_FACTOR_OK_RE:+|$AAA_FACTOR_OK_RE}" | grep -avE "$ADMIN_CMD_RE" > "$WORK/aaa_all.txt"
    if [ -n "${AAA_FACTOR_LOG:-}" ] && [ -n "$AAA_FACTOR_OK_RE" ]; then FACTLOGS=$(logs_in_window "$(basename "$AAA_FACTOR_LOG")*"); [ -n "$FACTLOGS" ] && catlogs $FACTLOGS | grep -aE "$AAA_FACTOR_OK_RE" >> "$WORK/aaa_all.txt"; fi
    NFACTOR_CFG=0; cg '^add authentication loginSchema |^add authentication policylabel ' | grep -q . && NFACTOR_CFG=1
    # eigene Adressen: ns.conf (ns ip, vserver, server, HA, serverIP) mit Objektname; dazu RFC 1918 und MGMT_NET_RE zur Laufzeit
    : > "$WORK/own_ips.txt"
    if [ -r "$NSCONF" ]; then
      cg '^add ns ip6? ' | awk '{print $4 "\tns ip"}' >> "$WORK/own_ips.txt"
      cg '^add (lb|cs|vpn|authentication|gslb|cr) vserver ' | awk '$5 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $5 "\t" $4}' >> "$WORK/own_ips.txt"
      cg '^add server ' | awk '$4 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $4 "\tserver " $3}' >> "$WORK/own_ips.txt"
      cg '^add HA node ' | awk -v m="$(msg AAA_OWN_HAPEER)" '{print $5 "\t" m}' >> "$WORK/own_ips.txt"
      cg ' -serverIP ' | sed 's/.*-serverIP \([0-9.]*\).*/\1/' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | awk '{print $1 "\tserverIP"}' >> "$WORK/own_ips.txt"
    fi
    own_obj() { awk -F'\t' -v i="$1" '$1==i { print $2; exit }' "$WORK/own_ips.txt"; }
    # Zeilen -> "epoch TAB ok|fail TAB ip TAB user" (Zeit aus "MM/DD/YYYY:HH:MM:SS" oder "YYYY/MM/DD:HH:MM:SS" der Zeile, sonst Syslog-Zeit)
    AAA_FAIL_RE="$AAA_FAIL_RE" AAA_OK_RE="$AAA_OK_RE" AAA_FACTOR_OK_RE="$AAA_FACTOR_OK_RE" AAA_RAWUSERS="$WORK/aaa_rawusers.txt" perl -MTime::Local -e '
      my %M=(Jan=>0,Feb=>1,Mar=>2,Apr=>3,May=>4,Jun=>5,Jul=>6,Aug=>7,Sep=>8,Oct=>9,Nov=>10,Dec=>11); my $now=time; my $cy=(localtime $now)[5]+1900;
      my $fre=$ENV{AAA_FACTOR_OK_RE}; open(RAW, ">", $ENV{AAA_RAWUSERS}) or die;
      while (<STDIN>) { chomp; my $k = /$ENV{AAA_FAIL_RE}/ ? "fail" : (/$ENV{AAA_OK_RE}/ ? "ok" : (($fre ne "" && /$fre/) ? "factor" : next));
        my $e;
        if (/(\d\d)\/(\d\d)\/(\d\d\d\d):(\d\d):(\d\d):(\d\d)/) { $e=eval { timegm($6,$5,$4,$2,$1-1,$3) } }
        elsif (/(\d\d\d\d)\/(\d\d)\/(\d\d):(\d\d):(\d\d):(\d\d)/) { $e=eval { timegm($6,$5,$4,$3,$2-1,$1) } }
        elsif (/^([A-Z][a-z][a-z]) +(\d\d?) (\d\d):(\d\d):(\d\d) / && exists $M{$1}) { $e=eval { timelocal($5,$4,$3,$2,$M{$1},$cy) }; $e=timelocal($5,$4,$3,$2,$M{$1},$cy-1) if defined $e && $e > $now+86400 }
        next unless defined $e;
        my ($ip,$u)=("",""); $ip=$1 if /(?:Client_ip|from|Clientip|client_ip)[ :=]+(\d+\.\d+\.\d+\.\d+)/i;
        my $det="";
        if ($k eq "factor") { $u=$1 if /for user: ([^ \s"]+)/; $u =~ s/"$//; next unless $u; $det=$1 if /current factor: ([^,]+),/; $det="factor $det" . (/Authentication failed/ ? " failed" : " succeeded"); my $raw=$u; print RAW "$u\n"; $u=lc $u; $u =~ s/^[^\\]+\\//; print "$e\tfactor\t-\t$u\t$raw\t$det\n"; next }
        $u=$1 if /(?:User|user:|for user|user)[ :=]+([^ \s"]+)/;
        my $raw=$u; if ($u ne "") { print RAW "$u\n"; $u=lc $u; $u =~ s/^[^\\]+\\//; }
        if ($k eq "fail") { $det=$1 if /Failure_reason "([^"]*)"/ } else { $det=$1 if /Browser_type "([^"]*)"/; $det =~ s/ .*//; $det="login $det" }
        next unless $ip; print "$e\t$k\t$ip\t$u\t$raw\t$det\n" }' < "$WORK/aaa_all.txt" | sort -n > "$WORK/aaa.tsv"
    # Kontozahlen je Adresse fuer die Adresslisten (18.24), fuer jede Adresse mit AAA-Ereignis: adresse, konten, konten_ok, fehl_ohne_konto, konten_norm
    awk -F'\t' '$2=="fail" { ips[$3]=1; if ($4=="" || $4=="-") { nou[$3]++; next } k=$3 SUBSEP $4; if (!(k in s)) { s[k]=1; u[$3]++ }
                             n=$4; sub(/@.*/, "", n); if (n=="") n=$4; kn=$3 SUBSEP n; if (!(kn in sn)) { sn[kn]=1; un[$3]++ } next }
      $2=="ok" { ips[$3]=1; k=$3 SUBSEP $4; if (!(k in so)) { so[k]=1; uo[$3]++ } }
      END { for (ip in ips) printf "%s\t%d\t%d\t%d\t%d\n", ip, u[ip]+0, uo[ip]+0, nou[ip]+0, un[ip]+0 }' "$WORK/aaa.tsv" > "$WORK/aaa_cnt.tsv"
    NAF=$(awk -F'\t' '$2=="fail"' "$WORK/aaa.tsv" | grep -c .); NFL=$(awk -F'\t' '$2=="factor"' "$WORK/aaa.tsv" | grep -c .)
    [ "$NFACTOR_CFG" -eq 1 ] && [ "$NFL" -eq 0 ] && [ "$NAF" -gt 0 ] && inf "$(msg AAA_NFACTOR_NO_LINES)" 1
    if [ "$NAF" -gt 0 ]; then
      # je Adresse: fail, konten, erster, letzter, max/min, erfolg-danach (gleiches Konto, innerhalb AAA_OK_WIN nach letztem Fehlversuch), Konten-Beispiele
      awk -F'\t' -v win="$(( ${AAA_OK_WIN:-5} * 60 ))" -v rate="${AAA_RATE:-10}" -v fip="${AAA_FAIL_IP:-5}" -v fus="${AAA_FAIL_USERS:-10}" -v sld="${AAA_SLEEPER_DAYS:-2}" -v sok="${AAA_SHARED_OK:-20}" -v sus="${AAA_SHARED_USERS:-10}" -v late="$(( ${AAA_OK_WIN_LATE:-1440} * 60 ))" '
        $2=="factor" { lastfac[$4]=$1; next }
        $2=="fail" { f[$3]++; if ($4=="" || $4=="-") nou[$3]++; k=$3 SUBSEP $4; fk[k]++; if (($4 in lastfac) && $1-lastfac[$4] >= 0 && $1-lastfac[$4] <= 120) { fexp[$3]++; fexpk[k]++ } if ($4!="" && $4!="-" && !(k in seen)) { seen[k]=1; users[$3]++; ul[$3]=(ul[$3]=="" ? $4 : ul[$3] "," $4) } if (!($3 in first)) first[$3]=$1; last[$3]=$1; lf[k]=$1; m=$3 SUBSEP int($1/60); pm[m]++; if (pm[m]>mx[$3]) mx[$3]=pm[m]; uf[$4]++
                     dk=$3 SUBSEP int($1/86400); if (!(dk in dseen)) { dseen[dk]=1; days[$3]++ }
                     if (!(k in useen)) { useen[k]=1; uips[$4]++; uipl[$4]=(uipl[$4]=="" ? $3 : uipl[$4] "," $3) } if (!($4 in ufirst)) ufirst[$4]=$1; ulast[$4]=$1; um=$4 SUBSEP int($1/60); upm[um]++; if (upm[um]>umx[$4]) umx[$4]=upm[um] }
        $2=="ok"   { okAll[$3]++; ku=$3 SUBSEP $4; k=ku; if (!(ku in okseen)) { okseen[ku]=1; okUsers[$3]++; okUL[$3]=(okUL[$3]=="" ? $4 : okUL[$3] "," $4) } okEver[$4]=1
                     if ((k in lf) && $1>=lf[k] && $1-lf[k]<=late) { lateOk[$3]++; d=$1-lf[k]; if (d>lateMax[$3]) lateMax[$3]=d; if (!((ku) in lateSeen)) { lateSeen[ku]=1; lateUL[$3]=(lateUL[$3]=="" ? $4 : lateUL[$3] "," $4) } }
                     k=$3 SUBSEP $4; if ((k in lf) && $1>=lf[k] && $1-lf[k]<=win) { okA[$3]++; if (!(k in okAseen)) { okAseen[k]=1; okAcc[$3]++ } okU[$4]=1; okL[$3]=(okL[$3]=="" ? $4 : okL[$3] "," $4) }
                     if (($4 in ulast) && $1>=ulast[$4] && $1-ulast[$4]<=win) { uokAny[$4]=1; uokIp[$4]=$3 } }
        END {
          for (ip in f) { if (f[ip] < fip && users[ip] < fus) continue; st = (okAll[ip]+0 >= sok && okUsers[ip]+0 >= sus) ? 1 : 0; if (mx[ip] >= rate || (users[ip] >= fus && !st)) { split(ip, o, "."); netm[o[1] "." o[2] "." o[3]]++ } }
          for (ip in f) { if (f[ip] < fip && users[ip] < fus && days[ip] < sld) continue
            sharedThr = (okAll[ip]+0 >= sok && okUsers[ip]+0 >= sus) ? 1 : 0
            ratemach = (mx[ip] >= rate) ? 1 : 0
            # Kontenzahl allein ist auf einer Sammeladresse kein Maschinenmerkmal; ein Treffer braucht Takt oder genau ein Erfolgskonto
            mach = (ratemach || (users[ip] >= fus && !sharedThr && okAcc[ip]+0 <= 1)) ? 1 : 0
            split(ip, o, "."); nm = netm[o[1] "." o[2] "." o[3]]+0; bynet = (!mach && !sharedThr && nm >= 2) ? 1 : 0; if (bynet) mach = 1
            burst = (!mach && users[ip] == 1 && mx[ip] >= 3 && last[ip]-first[ip] <= 600) ? 1 : 0
            sleeper = (!mach && users[ip] >= 2 && (days[ip] >= sld || last[ip]-first[ip] >= sld*86400)) ? 1 : 0   # Tage mit Versuchen oder Spanne zwischen erstem und letztem Versuch
            shared = (!mach && sharedThr) ? 1 : 0   # Sammeladresse: viele Erfolge vieler Konten, kein Maschinenverhalten
            v = (mach && okA[ip]>0) ? "TREFFER" : (mach ? (bynet ? "MASCHINE_NETZ" : "MASCHINE") : (shared ? "SAMMEL" : (okA[ip]>0 ? "NUTZER" : (sleeper ? "SCHLAEFER" : (burst ? "UNKLAR_BURST" : "UNKLAR")))))
            fexpn = fexp[ip]+0; if (fexpn > 0 && fexpn >= f[ip] && !mach) { adv="F"; v="FAKTOR" }
            nlate=0; if (!mach && (v=="SCHLAEFER" || v=="UNKLAR" || v=="UNKLAR_BURST")) { nlu=split(lateUL[ip], lz, ","); if (lateUL[ip]!="" && nlu >= users[ip]) { v="SPAET"; adv="G"; nlate=lateMax[ip] } }
            # Empfehlung: Konten mit Erfolg von dieser Adresse (A), ohne Erfolg von hier aber bekannt (B), unbekannt (C), bekannt bei Adresse ohne Erfolge (D)
            nu=split(ul[ip], uu, ","); wsucc=""; nosucc=""; nknown=0; nunk=0
            for (i=1;i<=nu;i++) { u=uu[i]; if ((ip SUBSEP u) in okseen) { wsucc=(wsucc=="" ? u : wsucc "," u) } else { nosucc=(nosucc=="" ? u "(" fk[ip SUBSEP u] ")" : nosucc "," u "(" fk[ip SUBSEP u] ")"); if (u in okEver) nknown++; else nunk++ } }
            adv = (okAll[ip]+0 > 0) ? ((nosucc=="") ? "A" : "B") : ((nknown + nunk == 1) ? "E" : ((nknown > 0) ? "D" : "C"))
            if (fexp[ip]+0 > 0 && fexp[ip] >= f[ip] && !mach) { adv="F"; v="FAKTOR" }
            printf "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\t%s\t%d\t%d\t%d\n", ip, f[ip], users[ip], first[ip], last[ip], mx[ip], okA[ip]+0, v, ul[ip], okL[ip], days[ip], okAll[ip]+0, okUsers[ip]+0, adv, okUL[ip], wsucc, nosucc, fexpn, int(nlate/3600), nou[ip]+0 }
          for (u in uf) printf "USER\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n", u, uf[u], (u in okU) ? 1 : 0, uips[u], ufirst[u], ulast[u], umx[u], (u in uokAny) ? 1 : 0, uipl[u], uokIp[u] > "/dev/stderr" }' "$WORK/aaa.tsv" 2>"$WORK/aaa_users.txt" | sort -t"$(printf '\t')" -k2,2 -rn > "$WORK/aaa_ip.txt"
      # Adressen, die nur ein Brute-Force-Konto bearbeitet haben, gehoeren zum Brute-Force-Befund, nicht zum Spraying
      { echo "__keins__"; awk -F'\t' -v bf="${AAA_BF_MIN:-20}" -v rate="${AAA_RATE:-10}" '$3 >= bf || $8 >= rate { print $2 }' "$WORK/aaa_users.txt"; } > "$WORK/aaa_bfusers.txt"   # Platzhalterzeile: leere erste Datei bricht NR==FNR
      awk -F'\t' 'NR==FNR { b[$1]=1; next } !($3==1 && ($9 in b))' "$WORK/aaa_bfusers.txt" "$WORK/aaa_ip.txt" > "$WORK/aaa_ip2.txt" && mv "$WORK/aaa_ip2.txt" "$WORK/aaa_ip.txt"
      # eigene Adressen heraus (eigener Befund); Schlaefer auch ueber die kumulierte Liste (tage >= AAA_SLEEPER_DAYS)
      : > "$WORK/aaa_own.txt"; : > "$WORK/aaa_ip2.txt"
      _cumsl="$(dirname "${OUTFILE:-.}")/ns_quickcheck_observed_ips.tsv"
      while IFS="$(printf '\t')" read -r _ip _rest; do
        [ -n "$_ip" ] || continue
        if is_trusted_ip "$_ip"; then _tc=$(echo "$_rest" | cut -f7 | tr 'A-Z' 'a-z'); case "$_tc" in schlaefer) _tc=sleeper ;; maschine_netz) _tc=maschine ;; unklar_burst) _tc=unklar ;; sammel) _tc=shared ;; esac; ip_note_aaa "aaa_$_tc" "$_ip" "$(echo "$_rest" | cut -f1)" "$(msg ADDR_SRC_AAA_FAIL_TRUSTED)"; continue; fi
        if is_internal_ip "$_ip" || [ -n "$(own_obj "$_ip")" ]; then printf '%s\t%s\n' "$_ip" "$_rest" >> "$WORK/aaa_own.txt"; continue; fi
        _v=$(echo "$_rest" | cut -f7); _u=$(echo "$_rest" | cut -f2)
        if [ "$_v" = UNKLAR ] && [ "$_u" -ge 2 ] && [ -f "$_cumsl" ]; then _td=$(grep -v '^#' "$_cumsl" | awk -F'\t' -v i="$_ip" '$2==i && NF>=11 { if ($7>m) m=$7 } END { print m+0 }'); [ "$_td" -ge "${AAA_SLEEPER_DAYS:-2}" ] && _rest=$(echo "$_rest" | awk -F'\t' -v OFS='\t' -v d="$_td" '{ $7="SCHLAEFER"; $10=d; print }'); fi
        printf '%s\t%s\n' "$_ip" "$_rest" >> "$WORK/aaa_ip2.txt"
      done < "$WORK/aaa_ip.txt"; mv "$WORK/aaa_ip2.txt" "$WORK/aaa_ip.txt"
      NOWN=$(grep -c . "$WORK/aaa_own.txt"); NSLP=$(awk -F'\t' '$8=="SCHLAEFER"' "$WORK/aaa_ip.txt" | grep -c .)
      NSHARED=$(awk -F'\t' '$8=="SAMMEL"' "$WORK/aaa_ip.txt" | grep -c .); NFACT=$(awk -F'\t' '$8=="FAKTOR"' "$WORK/aaa_ip.txt" | grep -c .); NLATE=$(awk -F'\t' '$8=="SPAET"' "$WORK/aaa_ip.txt" | grep -c .); NIP=$(awk -F'\t' '$8!="SAMMEL" && $8!="FAKTOR" && $8!="SPAET"' "$WORK/aaa_ip.txt" | grep -c .); NHIT=$(awk -F'\t' '$8=="TREFFER"' "$WORK/aaa_ip.txt" | grep -c .); NMACH=$(awk -F'\t' '$8 ~ /^MASCHINE/' "$WORK/aaa_ip.txt" | grep -c .)
      # Kontonamen in die Zuordnungstabelle (anon-Fassung maskiert sie)
      { cut -f2 "$WORK/aaa_users.txt"; cut -f4 "$WORK/aaa.tsv"; cat "$WORK/aaa_rawusers.txt" 2>/dev/null; } | grep -v '^$' | sort -u \
        | perl -ne 'chomp; print "$_\n"; my $v=$_; if ($v =~ s/[^\x20-\x7e]/./g) { print "$v\n"; print lc($v), "\n" }' | sort -u | anon_add_many user
      # Brute Force auf einzelne Konten: viele Versuche auf ein Konto (AAA_BF_MIN) oder AAA_RATE/min auf ein Konto, von beliebig vielen Adressen
      # aaa_users.txt: USER, konto, fehl, erfolg-gleiche-adresse, adressen, erster, letzter, max/min, erfolg-danach-beliebig, adressliste, erfolgsadresse
      awk -F'\t' -v bf="${AAA_BF_MIN:-20}" -v rate="${AAA_RATE:-10}" '$3 >= bf || $8 >= rate' "$WORK/aaa_users.txt" | sort -t"$(printf '\t')" -k3,3 -rn > "$WORK/aaa_bf0.txt"
      : > "$WORK/aaa_bf.txt"
      while IFS="$(printf '\t')" read -r _l; do _ips=$(echo "$_l" | cut -f10 | tr ',' ' '); _alltr=1; for _ip in $_ips; do is_trusted_ip "$_ip" || _alltr=0; done
        if [ "$_alltr" -eq 1 ] && [ -n "$_ips" ]; then for _ip in $_ips; do ip_note_aaa aaa_bruteforce "$_ip" "$(echo "$_l" | cut -f3)" "$(msg ADDR_SRC_AAA_BF_TRUSTED)" bf_account "$(echo "$_l" | cut -f5)"; done; else printf '%s\n' "$_l" >> "$WORK/aaa_bf.txt"; fi; done < "$WORK/aaa_bf0.txt"
      NBF=$(grep -c . "$WORK/aaa_bf.txt"); NBFHIT=$(awk -F'\t' '$9==1' "$WORK/aaa_bf.txt" | grep -c .)
      if [ "$NBFHIT" -gt 0 ]; then TRACES=1; COMPROMISE=1; flag_red "$(msg AAA_BF_HIT_RED "$NBFHIT")"
        awk -F'\t' -v mr="$(msg_raw AAA_BF_HIT_ROW)" 'function m(t,a,b,c,d,e,f,g,h,i) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); gsub(/%9/,i,t); return t } $9==1 { print m(mr, $2, $3, $5, $11) }' "$WORK/aaa_bf.txt" | LINE_MAX=0 show 10 1
        out "          | $(msg AAA_BF_HIT_TODO_DET)" 1; fi
      if [ "$NBF" -gt "$NBFHIT" ]; then flag_yel "$(msg AAA_BF_YEL "$((NBF - NBFHIT))")"
        awk -F'\t' -v mr="$(msg_raw AAA_BF_ROW)" -v mm="$(msg_raw AAA_BF_MORE_ROW)" 'function m(t,a,b,c,d,e,f,g,h,i) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); gsub(/%9/,i,t); return t } $9!=1 && n<10 { n++; split($10, a, ","); ex=a[1]; for (i=2;i<=3 && i in a;i++) ex=ex ", " a[i]; if ($5>3) ex=ex ", +" ($5-3)
            cmd="perl -MPOSIX -e \"print strftime(q(%d.%m. %H:%M), localtime(" $6 "))\""; cmd | getline t1; close(cmd); cmd="perl -MPOSIX -e \"print strftime(q(%d.%m. %H:%M), localtime(" $7 "))\""; cmd | getline t2; close(cmd)
            print m(mr, sprintf("%-14s", $2), sprintf("%4d", $3), sprintf("%2d", $5), ex, t1, t2, $8) }
          END { if (NR>10) print m(mm, NR-10) }' "$WORK/aaa_bf.txt" | LINE_MAX=0 show 11 1
        # je Adresse die hoechste Zahl an Adressen, die dasselbe Konto beschiessen (konto_adressen, 18.24)
        awk -F'\t' '$9!=1 { n=split($10, a, ","); for (i=1;i<=n;i++) if (a[i]!="" && $5+0 > m[a[i]]+0) m[a[i]]=$5+0 } END { for (i in m) print i "\t" m[i] }' "$WORK/aaa_bf.txt" | sort | while IFS="$(printf '\t')" read -r _ip _ka; do [ -n "$_ip" ] && ip_note_aaa aaa_bruteforce "$_ip" 1 "$(msg ADDR_SRC_AAA_BF)" bf_account "$_ka"; done
        out "          | $(msg AAA_BF_RESULT_DET)" 1
        out "          | $(msg AAA_BF_TODO_DET)" 1; fi
      if [ "$NHIT" -gt 0 ]; then TRACES=1; COMPROMISE=1; flag_red "$(msg AAA_HIT_RED "$NHIT")"
        awk -F'\t' -v mr="$(msg_raw AAA_HIT_ROW)" 'function m(t,a,b,c,d,e,f,g,h,i) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); gsub(/%9/,i,t); return t } $8=="TREFFER" { print m(mr, $1, $2, $3, $10) }' "$WORK/aaa_ip.txt" | show 10 1
        awk -F'\t' -v rate="${AAA_RATE:-10}" -v fus="${AAA_FAIL_USERS:-10}" '$8=="TREFFER" { print $1 "\t" (($6+0 >= rate) ? "machine_rate" : (($3+0 >= fus) ? "machine_accounts" : "machine_net")) }' "$WORK/aaa_ip.txt" | while IFS="$(printf '\t')" read -r _ip _g; do ip_note_aaa aaa_hit "$_ip" 1 "$(msg ADDR_SRC_AAA_HIT)" "$_g"; done
        out "          | $(msg AAA_HIT_TODO_DET)" 1; fi
      if [ "$NSLP" -gt 0 ]; then flag_yel "$(msg AAA_SLEEPER_YEL "$NSLP")"
        awk -F'\t' -v mr="$(msg_raw AAA_SLEEPER_ROW)" -v ms="$(msg_raw AAA_ADV_SUCC_ROW)" -v ma="$(msg AAA_ADV_A)" -v mb="$(msg AAA_ADV_B)" -v mc="$(msg AAA_ADV_C)" -v md="$(msg AAA_ADV_D)" -v me="$(msg AAA_ADV_E)" -v mfx="$(msg_raw AAA_ADV_FACTOR_FRAG)" 'function m(t,a,b,c,d,e,f,g,h,i) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); gsub(/%9/,i,t); return t } function adv(ip, oa, ou, oul, ns, code, fx,   l) { l=oul; n=split(oul, z, ","); if (n>3) l=z[1] "," z[2] "," z[3] ",+" (n-3); if (l=="") l="-"; print m(ms, oa, ou, l, (ns=="" ? "-" : ns)); if (fx+0 > 0) print m(mfx, fx); print (code=="A" ? ma : (code=="B" ? mb : (code=="C" ? mc : (code=="E" ? me : md)))) } $8=="SCHLAEFER" { split($9, a, ","); ex=a[1]; for (i=2;i<=5 && i in a;i++) ex=ex ", " a[i]; if ($3>5) ex=ex ", +" ($3-5)
            cmd="perl -MPOSIX -e \"print strftime(q(%d.%m.), localtime(" $4 "))\""; cmd | getline t1; close(cmd); cmd="perl -MPOSIX -e \"print strftime(q(%d.%m.), localtime(" $5 "))\""; cmd | getline t2; close(cmd)
            sp=int(($5-$4)/86400)+1; print m(mr, sprintf("%-16s", $1), sprintf("%4d", $2), sprintf("%3d", $3), $11, sp, t1, t2, $6, ex); adv($1, $12, $13, $15, $17, $14, $18) }' "$WORK/aaa_ip.txt" | LINE_MAX=0 show 30 1
        awk -F'\t' '$8=="SCHLAEFER" {print $1 "\t" $2}' "$WORK/aaa_ip.txt" | while IFS="$(printf '\t')" read -r _ip _n; do ip_note_aaa aaa_sleeper "$_ip" "$_n" "$(msg ADDR_SRC_AAA_SLEEPER)" sleeper; done
        out "          | $(msg AAA_SLEEPER_RESULT_DET)" 1
        out "          | $(msg AAA_SLEEPER_TODO_DET)" 1; fi
      if [ "$NLATE" -gt 0 ]; then inf "$(msg AAA_LATE_INFO "$NLATE" "$(( ${AAA_OK_WIN_LATE:-1440} / 60 ))")" 1
        awk -F'\t' -v mr="$(msg_raw AAA_LATE_ROW)" 'function m(t,a,b,c,d,e) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); return t } $8=="SPAET" { print m(mr, sprintf("%-16s", $1), $2, $3, $19, $9) }' "$WORK/aaa_ip.txt" | LINE_MAX=0 show 10 1
        awk -F'\t' '$8=="SPAET" {print $1 "\t" $2}' "$WORK/aaa_ip.txt" | while IFS="$(printf '\t')" read -r _ip _n; do ip_note_aaa aaa_late_user "$_ip" "$_n" "$(msg ADDR_SRC_AAA_LATE)"; done
        out "          | $(msg AAA_ADV_G)" 1; fi
      if [ "$NFACT" -gt 0 ]; then inf "$(msg AAA_FACTOR_INFO "$NFACT")" 1
        awk -F'\t' -v mr="$(msg_raw AAA_FACTOR_ROW)" 'function m(t,a,b,c,d) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); return t } $8=="FAKTOR" { print m(mr, sprintf("%-16s", $1), $2, $3, $9) }' "$WORK/aaa_ip.txt" | LINE_MAX=0 show 10 1
        awk -F'\t' '$8=="FAKTOR" {print $1 "\t" $2}' "$WORK/aaa_ip.txt" | while IFS="$(printf '\t')" read -r _ip _n; do ip_note_aaa aaa_factor_ok "$_ip" "$_n" "$(msg ADDR_SRC_AAA_FACTOR)"; done
        out "          | $(msg AAA_ADV_F)" 1; fi
      if [ "$NSHARED" -gt 0 ]; then inf "$(msg AAA_SHARED_INFO "$NSHARED" "${AAA_SHARED_OK:-20}" "${AAA_SHARED_USERS:-10}")" 1
        awk -F'\t' -v mr="$(msg_raw AAA_SHARED_ROW)" 'function m(t,a,b,c,d,e) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); return t } $8=="SAMMEL" { print m(mr, sprintf("%-16s", $1), $12, $13, $2, $3) }' "$WORK/aaa_ip.txt" | LINE_MAX=0 show 10 1
        awk -F'\t' '$8=="SAMMEL" {print $1 "\t" $2}' "$WORK/aaa_ip.txt" | while IFS="$(printf '\t')" read -r _ip _n; do ip_note_aaa aaa_shared "$_ip" "$_n" "$(msg ADDR_SRC_AAA_SHARED)"; done
        out "          | $(msg AAA_SHARED_RESULT_DET)" 1; fi
      if [ "$NIP" -gt "$((NHIT + NSLP))" ]; then
        flag_yel "$(msg AAA_SPRAY_YEL "$NAF" "$NIP" "$NMACH")"
        [ "$NIP" -gt 1 ] && out "          | $(msg TRACE_NETS_DET "$(awk -F'\t' '$8!="NUTZER" && $8!="SAMMEL" && $8!="FAKTOR" && $8!="SPAET" { print $2, $1 }' "$WORK/aaa_ip.txt" | net24_summary)")" 1
        NNUT=$(awk -F'\t' '$8=="NUTZER"' "$WORK/aaa_ip.txt" | grep -c .); NUNK=$(awk -F'\t' '$8 ~ /^UNKLAR/' "$WORK/aaa_ip.txt" | grep -c .)
        out "$(msg AAA_SPRAY_SPLIT_DET "          | $NUNK" "$NMACH" "$NNUT")" 1
        { awk -F'\t' '$8 ~ /^UNKLAR/' "$WORK/aaa_ip.txt" | head -10; awk -F'\t' '$8 ~ /^MASCHINE/' "$WORK/aaa_ip.txt" | head -10; } | awk -F'\t' -v mx=20 -v mr="$(msg_raw AAA_SPRAY_ROW)" -v ms="$(msg_raw AAA_ADV_SUCC_ROW)" -v ma="$(msg AAA_ADV_A)" -v mb="$(msg AAA_ADV_B)" -v mc="$(msg AAA_ADV_C)" -v md="$(msg AAA_ADV_D)" -v me="$(msg AAA_ADV_E)" -v mfx="$(msg_raw AAA_ADV_FACTOR_FRAG)" -v rm="$(msg AAA_RATE_MACHINE)" -v rmn="$(msg AAA_RATE_MACHINE_NET)" -v ru="$(msg AAA_RATE_USER)" -v rub="$(msg AAA_RATE_UNCLEAR_BURST)" -v ruc="$(msg AAA_RATE_UNCLEAR)" -v yes="$(msg TRACE_YES)" -v no="$(msg TRACE_NO)" 'function m(t,a,b,c,d,e,f,g,h,i) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); gsub(/%9/,i,t); return t } function adv(ip, oa, ou, oul, ns, code, fx,   l) { l=oul; n=split(oul, z, ","); if (n>3) l=z[1] "," z[2] "," z[3] ",+" (n-3); if (l=="") l="-"; print m(ms, oa, ou, l, (ns=="" ? "-" : ns)); if (fx+0 > 0) print m(mfx, fx); print (code=="A" ? ma : (code=="B" ? mb : (code=="C" ? mc : (code=="E" ? me : md)))) } $8!="TREFFER" && n<mx { n++; split($9, a, ","); ex=a[1]; for (i=2;i<=5 && i in a;i++) ex=ex ", " a[i]; if ($3>5) ex=ex ", +" ($3-5)
            cmd="perl -MPOSIX -e \"print strftime(q(%d.%m. %H:%M), localtime(" $4 "))\""; cmd | getline t1; close(cmd); cmd="perl -MPOSIX -e \"print strftime(q(%d.%m. %H:%M), localtime(" $5 "))\""; cmd | getline t2; close(cmd)
            v = ($8=="MASCHINE") ? rm : (($8=="MASCHINE_NETZ") ? rmn : (($8=="NUTZER") ? ru : (($8=="UNKLAR_BURST") ? rub : ruc)))
            print m(mr, sprintf("%-16s", $1), sprintf("%4d", $2), sprintf("%3d", $3), t1, t2, $6, ($7>0 ? yes : no), v, ex); adv($1, $12, $13, $15, $17, $14, $18) }
          END { }' | LINE_MAX=0 show 60 1
        [ "$((NUNK + NMACH))" -gt 20 ] && out "          | $(msg AAA_SPRAY_MORE_DET "$((NUNK + NMACH - 20))")" 1
        awk -F'\t' -v rate="${AAA_RATE:-10}" '$8 ~ /^MASCHINE/ { print $1 "\t" $2 "\t" (($8=="MASCHINE_NETZ") ? "machine_net" : (($6+0 >= rate) ? "machine_rate" : "machine_accounts")) }' "$WORK/aaa_ip.txt" | while IFS="$(printf '\t')" read -r _ip _n _g; do ip_note_aaa aaa_bruteforce "$_ip" "$_n" "$(msg ADDR_SRC_AAA_MACHINE)" "$_g"; done
        out "          | $(msg AAA_TOP_ACCOUNTS_DET "$(sort -t"$(printf '\t')" -k3,3 -rn "$WORK/aaa_users.txt" | head -8 | awk -F'\t' -v sf="$(msg AAA_TOP_ACCOUNT_SUCCESS_FRAG)" '{ printf "%s (%d%s) ", $2, $3, ($4==1 ? sf : "") }')")" 1
        out "$(msg AAA_ACCOUNTS_TOTAL_DET "          | $(cut -f2 "$WORK/aaa_users.txt" | grep -vc '^$')" "$(awk -F'\t' '$3==1' "$WORK/aaa_users.txt" | grep -c .)")" 1
        out "          | $(msg TRACE_LOG_DET "$(log_hits "$AAA_FAIL_RE" $NSLOGS)")" 1
        out "          | $(msg AAA_SPRAY_RESULT_DET "${AAA_RATE:-10}" "${AAA_FAIL_USERS:-10}" "${AAA_OK_WIN:-5}")" 1
        out "          | $(msg AAA_SPRAY_TODO_DET)" 1
      elif [ "$NIP" -eq 0 ] && [ "$NOWN" -eq 0 ]; then inf "$(msg AAA_BELOW_THRESHOLD "$NAF" "${AAA_FAIL_IP:-5}" "${AAA_FAIL_USERS:-10}")" 1; fi
      if [ "$NOWN" -gt 0 ]; then
        NOWNHIT=$(awk -F'\t' '$8=="TREFFER"' "$WORK/aaa_own.txt" | grep -c .)
        [ "$NOWNHIT" -gt 0 ] && { TRACES=1; COMPROMISE=1; flag_red "$(msg AAA_OWN_HIT_RED "$NOWNHIT")"; awk -F'\t' -v mr="$(msg_raw AAA_HIT_ROW)" 'function m(t,a,b,c,d,e,f,g,h,i) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); gsub(/%9/,i,t); return t } $8=="TREFFER" { print m(mr, $1, $2, $3, $10) }' "$WORK/aaa_own.txt" | show 5 1; }
        flag_yel "$(msg AAA_OWN_YEL "$NOWN")"
        awk -F'\t' '$8!="TREFFER" { print }' "$WORK/aaa_own.txt" | while IFS="$(printf '\t')" read -r _ip _f _u _t1 _t2 _mx _ok _v _ul _rest; do
          _o=$(own_obj "$_ip"); [ -n "$_o" ] && _o=" (ns.conf: $_o)" || _o="$(msg AAA_OWN_INTERNAL_FRAG)"
          _ex=$(echo "$_ul" | tr ',' '\n' | head -5 | tr '\n' ',' | sed 's/,$//; s/,/, /g')
          printf '%s\n' "$(msg AAA_OWN_ROW "$_ip" "$_o" "$_f" "$_u" "$(fmtdate "$_t1")" "$(fmtdate "$_t2")" "$_mx" "$( [ "$_ok" -gt 0 ] && msg TRACE_YES || msg TRACE_NO )" "$_ex")"; done | LINE_MAX=0 show 10 1
        out "          | $(msg AAA_OWN_RESULT_DET)" 1
        out "          | $(msg AAA_OWN_TODO_DET)" 1
      fi
    else grn "$(msg AAA_NONE_OK)"; fi
  fi
fi

# =============================================================================
prof_mark b4-aaa
# --- Shell-Aktivitaet (18.1): bash.log/sh.log, Sitzungen je PID; Login-Korrelation ueber auth.log (Annahme: Anmeldung in SHELL_LOGIN_WIN davor)
SHELL_N=0; SHELL_SUSPECT=0
SHELLLOGS=$(logs_in_window 'bash.log*'; logs_in_window 'sh.log*')
if [ "${SHELL_CHECK:-0}" = 1 ] && [ -n "$SHELL_LOG_RE" ] && [ -n "$SHELLLOGS" ]; then
  # nur interaktive Sitzungen (pts, Konsole); Systemscripte loggen mit Konto und TTY "(null)"
  catlogs $SHELLLOGS | grep -aE "$SHELL_LOG_RE" | grep -aE ' on /dev/(pts|ttyu|ttyv|console)' | grep -avE "${SHELL_OWN_RE:-ns_quickcheck}" > "$WORK/shell_lines.txt"
  if [ -s "$WORK/shell_lines.txt" ]; then
    catlogs $AUTHLOGS 2>/dev/null | grep -aE "${AUTH_LOGIN_RE:-sshd}" | grep -v '#nsinternal#' > "$WORK/shell_logins.txt"
    SUSP="$SHELL_SUSPECT_RE" LOGINS="$WORK/shell_logins.txt" WIN="$(( ${SHELL_LOGIN_WIN:-10} * 60 ))" perl -MTime::Local -e '
      my %M=(Jan=>0,Feb=>1,Mar=>2,Apr=>3,May=>4,Jun=>5,Jul=>6,Aug=>7,Sep=>8,Oct=>9,Nov=>10,Dec=>11); my $now=time; my $y=(localtime $now)[5]+1900;
      sub ep { my $l=shift; return undef unless $l =~ /^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) / && exists $M{$1}; my $e=eval { timelocal($5,$4,$3,$2,$M{$1},$y) }; return undef unless defined $e; $e=timelocal($5,$4,$3,$2,$M{$1},$y-1) if $e > $now+86400; return $e }
      my @lg; if (open(my $h,"<",$ENV{LOGINS})) { while (<$h>) { chomp; my $e=ep($_); next unless defined $e; my ($u,$ip)=("",""); if (/for ([^ ]+) from ([0-9.]+)/) { ($u,$ip)=($1,$2) } elsif (/ as ([^ ]+)/) { ($u,$ip)=($1,"console") } push @lg, [$e,$u,$ip] } close $h }
      my (%s,@ord); my $susp=$ENV{SUSP};
      while (<STDIN>) { chomp; my $e=ep($_); next unless defined $e; next unless /bash\[(\d+)\]: ([^ ]+) on ([^ ]+) shell_command="(.*)"\s*$/; my ($pid,$u,$tty,$cmd)=($1,$2,$3,$4);
        if (!$s{$pid}) { $s{$pid}={pid=>$pid,u=>$u,tty=>$tty,first=>$e,last=>$e,n=>0,cmds=>[],susp=>[]}; push @ord,$pid }
        my $x=$s{$pid}; $x->{last}=$e if $e>$x->{last}; $x->{first}=$e if $e<$x->{first}; $x->{n}++; push @{$x->{cmds}}, $cmd;
        push @{$x->{susp}}, $cmd if $susp ne "" && $cmd =~ /$susp/ }
      for my $pid (@ord) { my $x=$s{$pid}; my ($lu,$lip)=("","");
        for my $l (sort { $b->[0] <=> $a->[0] } @lg) { if ($l->[0] <= $x->{first} && $x->{first}-$l->[0] <= $ENV{WIN}) { ($lu,$lip)=($l->[1],$l->[2]); last } }
        my @t1=localtime($x->{first}); my @t2=localtime($x->{last});
        printf "%s\t%s\t%s\t%04d-%02d-%02d %02d:%02d\t%02d:%02d\t%d\t%s\t%s\t%d\t%s\n", $pid, $x->{u}, $x->{tty}, $t1[5]+1900,$t1[4]+1,$t1[3],$t1[2],$t1[1], $t2[2],$t2[1], $x->{n}, ($lu eq "" ? "-" : $lu), ($lip eq "" ? "-" : $lip), scalar(@{$x->{susp}}), join(" || ", @{$x->{cmds}}) }
    ' < "$WORK/shell_lines.txt" > "$WORK/shell_sessions.tsv"
    SHELL_N=$(grep -c . "$WORK/shell_sessions.tsv"); SHELL_SUSPECT=$(awk -F'\t' '$9+0 > 0' "$WORK/shell_sessions.tsv" | grep -c .)
    _nologin=$(awk -F'\t' '$8=="-" && $3 !~ /ttyu|console/' "$WORK/shell_sessions.tsv" | grep -c .)
    _ext=$(awk -F'\t' '$8!="-" && $8!="console" { print $8 }' "$WORK/shell_sessions.tsv" | sort -u | while read -r _ip; do is_internal_ip "$_ip" || echo "$_ip"; done | tr '\n' ' ')
    if [ "$SHELL_SUSPECT" -gt 0 ]; then TRACES=1; flag_red "$(msg SHELL_SUSPECT_RED "$SHELL_SUSPECT")"
      awk -F'\t' '$9+0 > 0 { print $8 }' "$WORK/shell_sessions.tsv" | while read -r _ip; do case "$_ip" in -|console) echo x ;; *) is_internal_ip "$_ip" || echo x ;; esac; done | grep -q x && COMPROMISE=1
      awk -F'\t' -v mr="$(msg_raw SHELL_SESSION_ROW)" 'function m(t,a,b,c,d,e,f,g,h) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); return t } $9+0 > 0 { print m(mr, $4, $5, $2, $3, $1, $6, $7, $8) }' "$WORK/shell_sessions.tsv" | show 10 1
      awk -F'\t' '$9+0 > 0 { n=split($10, c, " [|][|] "); for (i=1;i<=n;i++) print "    " c[i] }' "$WORK/shell_sessions.tsv" | grep -aE "$SHELL_SUSPECT_RE" | head -n "${SHELL_CMD_MAX:-50}" | show 10 1
      awk -F'\t' '$9+0 > 0 && $8!="-" && $8!="console" { print $8 }' "$WORK/shell_sessions.tsv" | sort -u | while read -r _ip; do ip_note shell_source "$_ip" 1 "$(msg ADDR_SRC_SHELL)"; done
      out "          | $(msg SHELL_SUSPECT_TODO_DET)" 1
    fi
    if [ "$_nologin" -gt 0 ]; then flag_yel "$(msg SHELL_NOLOGIN_YEL "$_nologin" "${SHELL_LOGIN_WIN:-10}" "${_ext:--}")"
    elif [ -n "$_ext" ]; then flag_yel "$(msg SHELL_EXT_YEL "$_ext")"; fi
    if [ "$_nologin" -gt 0 ]; then
      awk -F'\t' -v mr="$(msg_raw SHELL_SESSION_ROW)" 'function m(t,a,b,c,d,e,f,g,h) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); return t } $8=="-" && $3 !~ /ttyu|console/ { print m(mr, $4, $5, $2, $3, $1, $6, $7, $8) }' "$WORK/shell_sessions.tsv" | show 10 1
      out "          | $(msg SHELL_NOLOGIN_DET)" 1
    fi
    inf "$(msg SHELL_SESSIONS_INFO "$SHELL_N" "$(cut -f2 "$WORK/shell_sessions.tsv" | sort | uniq -c | awk '{ printf "%s (%s) ", $2, $1 }')")" 1
    awk -F'\t' -v mr="$(msg_raw SHELL_SESSION_ROW)" 'function m(t,a,b,c,d,e,f,g,h) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); gsub(/%4/,d,t); gsub(/%5/,e,t); gsub(/%6/,f,t); gsub(/%7/,g,t); gsub(/%8/,h,t); return t } { print m(mr, $4, $5, $2, $3, $1, $6, $7, $8) }' "$WORK/shell_sessions.tsv" | show 8 1
    awk -F'\t' '{ n=split($10, c, " [|][|] "); for (i=1;i<=n;i++) print "    " $2 "@" $3 ": " c[i] }' "$WORK/shell_sessions.tsv" | head -n "${SHELL_CMD_MAX:-50}" | show 8 1
    out "          | $(msg TRACE_LOG_DET "$(log_lines_in "$WORK/shell_lines.txt" $SHELLLOGS)")" 1
  fi
elif [ "${SHELL_CHECK:-0}" != 1 ] && [ -n "$SHELLLOGS" ]; then inf "$(msg SHELL_CHECK_OFF_INFO)" 1
fi
prof_mark b4-shell
# Sperre greift nicht (18.21): gesperrte Adressen, die nach ihrem Sperrdatum erneut auftreten, ueber alle Quellen mit Zeitpunkt
# (Access-Log, AAA-Ereignisse, SSH). Ein Durchlauf; Sperrliste als Hash, Netze je Adresse einmal geprueft.
#   R  Ereignis an einem Tag nach dem Sperrdatum                    -> ROT
#   S  Ereignis nur am Sperrtag (die Liste kennt keine Uhrzeit)     -> GELB
#   N  Eintrag ohne Sperrdatum, A  ACL aus ns.conf (nie mit Datum)  -> GELB (vor oder nach der Sperre nicht entscheidbar)
# Die rote Gruppe steht seit 18.22 als Kategorie blocked_leak in den Adresslisten.
# Je Befund die 20 Adressen mit den meisten Ereignissen, der Rest als Zahl.
# Steht eine Adresse auch in trusted_ips, gilt wie im Kopf gemeldet die Sperrliste. Nur Datei und Logs; kein Zugriff auf andere Werkzeuge.
# 18.25: Sperrzeilen mit Uhrzeit trennen vor und nach der Sperre auch am Sperrtag (Gruppe S entfaellt fuer sie). Jede Adresszeile nennt
# die Liste der geltenden Sperrzeile und, wenn die Simple ACLs lesbar sind, die Regel zur Adresse (Zuordnung ueber srcIP).
# Simple ACLs der Appliance: online ueber die CLI-Ebene, offline aus state/show_ns_simpleacl.txt. sacl.tsv: name, action, hits, srcip,
# protokoll, port, ttl. SACL_OK=1: Ausgabe gelesen (auch ohne Regeln); SACL_ERR: Fehlertext, wenn die Abfrage scheiterte.
SACL_OK=0; SACL_N=0; SACL_TTL=0; SACL_QCB=0; SACL_ERR=""; _sarc=0; : > "$WORK/sacl.tsv"; : > "$WORK/sacl.txt"
if [ "$CLI_MODE" != none ]; then cli "show ns simpleacl" > "$WORK/sacl.txt" 2>/dev/null; _sarc=$?; SACL_OK=1
elif [ "$MODE" = offline ] && [ -f "$STATE/show_ns_simpleacl.txt" ]; then cat "$STATE/show_ns_simpleacl.txt" > "$WORK/sacl.txt"; SACL_OK=1; fi
if [ "$SACL_OK" -eq 1 ]; then
  perl -ne 'sub fl { print join("\t", map { $r{$_} // "" } qw(name action hits ip proto port ttl)), "\n" if %r; %r=() }
    if (/^\s*\d+\)\s+Name:\s*(\S+)/) { fl(); $r{name}=$1; next } next unless %r;
    $r{action}=$1 if /Action:\s*(\S+)/; $r{hits}=$1 if /Hits:\s*(\d+)/; $r{ip}=$1 if /srcIP\s*=\s*(\d+\.\d+\.\d+\.\d+)/;
    $r{proto}=$1 if /Protocol:\s*(\S+)/; $r{port}=$1 if /DestPort\s*=\s*(\d+)/; $r{ttl}=$1 if /TTL:\s*(\d+)/; END { fl() }' "$WORK/sacl.txt" > "$WORK/sacl.tsv" 2>/dev/null
  SACL_N=$(grep -c . "$WORK/sacl.tsv"); SACL_TTL=$(awk -F'\t' '$7+0 > 0' "$WORK/sacl.tsv" | grep -c .)
  [ -n "${QUICKCHECK_BLOCK_ACL_PREFIX:-}" ] && SACL_QCB=$(awk -F'\t' -v p="$QUICKCHECK_BLOCK_ACL_PREFIX" 'index($1, p) == 1' "$WORK/sacl.tsv" | grep -c .)
  if [ "$SACL_N" -eq 0 ]; then
    if [ "$_sarc" -eq 124 ]; then SACL_OK=0; SACL_ERR="Timeout"
    elif grep -qaE '^[[:space:]]*ERROR' "$WORK/sacl.txt" || { [ "$_sarc" -ne 0 ] && ! grep -qa 'Done' "$WORK/sacl.txt"; }; then
      SACL_OK=0; SACL_ERR=$(grep -a . "$WORK/sacl.txt" | head -1 | tr -c '\11\12\40-\176' '.' | cut -c1-160); [ -n "$SACL_ERR" ] || SACL_ERR="rc=$_sarc"; fi
  fi
fi
BLOCK_LEAK=0
if [ "${BLOCKED_N:-0}" -gt 0 ]; then
  { catlogs $ACCLOGS; catlogs $AUTHLOGS; } 2>/dev/null | BT="$BLOCKED_TAB" TT="$TRUSTED_TAB" AAA="$WORK/aaa.tsv" NOWE="$NOW" AFR="${AUTH_FAIL_RE:-}" ALR="${AUTH_LOGIN_RE:-}" \
    K_ACC="$(msg_raw BLOCK_KIND_ACC_FRAG)" K_FAIL="$(msg_raw BLOCK_KIND_AAA_FAIL_FRAG)" K_OK="$(msg_raw BLOCK_KIND_AAA_OK_FRAG)" K_SSH="$(msg_raw BLOCK_KIND_SSH_FRAG)" \
    perl -MPOSIX -e '
    my %M=(Jan=>1,Feb=>2,Mar=>3,Apr=>4,May=>5,Jun=>6,Jul=>7,Aug=>8,Sep=>9,Oct=>10,Nov=>11,Dec=>12);
    sub toint { my @p=split /\./, $_[0]; return (($p[0]*256+$p[1])*256+$p[2])*256+$p[3] }
    sub load { my ($f)=@_; my (%one,@net); open(my $h, "<", $f) or return ({}, []);
      while (my $l=<$h>) { chomp $l; my @c=split /\t/, $l, -1; next unless defined $c[0] && $c[0] =~ m{^(\d+\.\d+\.\d+\.\d+)(?:/(\d+))?$};
        my ($ip,$b)=($1,$2); if (defined $b && $b < 32) { push @net, [$b, ($b==0 ? 0 : int(toint($ip)/2**(32-$b))), [@c]] } else { $one{$ip} //= [@c] } }
      close $h; return (\%one, \@net) }
    my ($bone,$bnet)=load($ENV{BT}); my ($tone,$tnet)=load($ENV{TT}); my (%cb,%ct);
    sub dt { my $r=shift; return ($r && defined $r->[2] && $r->[2] =~ /^\d{4}-\d\d-\d\d$/) ? $r->[2] . " " . ($r->[5] // "") : "" }
    sub look { my ($ip,$one,$net,$c)=@_; return $c->{$ip} if exists $c->{$ip}; my $r=$one->{$ip}; my $rn;
      if (@$net) { my $n=toint($ip); for my $e (@$net) { if ($e->[0]==0 || int($n/2**(32-$e->[0]))==$e->[1]) { $rn=$e->[2]; last } } }
      $r=$rn if $rn && (!$r || dt($rn) gt dt($r));   # juengstes Sperrdatum gilt, auch zwischen Einzeladresse und Netz
      return $c->{$ip}=$r }
    my (%aft,%same,%nod,%last,%kinds,%row);
    sub ev { my ($ip,$day,$ts,$kind)=@_; my $r=look($ip,$bone,$bnet,\%cb) or return;
      my $s=$r->[2] // ""; my $g;
      if ($s =~ /^(\d{4})-(\d\d)-(\d\d)$/) { my $sd="$1$2$3"; my $tm=$r->[5] // "";
        if ($tm =~ /^\d\d:\d\d$/) { if ($ts gt "$s $tm") { $g="R"; $aft{$ip}++ } else { return } }   # 18.25: mit Uhrzeit ist auch der Sperrtag entscheidbar
        elsif ($day > $sd) { $g="R"; $aft{$ip}++ } elsif ($day == $sd) { $g="S"; $same{$ip}++ } else { return } }
      else { $g="N"; $nod{$ip}++ }
      $row{$ip}=$r; $kinds{$ip}{$g}{$kind}++; $last{$ip}{$g}=$ts if !defined $last{$ip}{$g} || $ts gt $last{$ip}{$g} }
    if (open(my $a, "<", $ENV{AAA})) { while (my $l=<$a>) { my @c=split /\t/, $l; next unless defined $c[2] && $c[0] =~ /^\d+$/ && ($c[1] eq "fail" || $c[1] eq "ok");
        my @t=localtime($c[0]); ev($c[2], strftime("%Y%m%d", @t), strftime("%Y-%m-%d %H:%M", @t), $c[1] eq "ok" ? "K_OK" : "K_FAIL") } close $a }
    my @n=localtime($ENV{NOWE} || time); my ($cy,$cm)=($n[5]+1900,$n[4]+1);
    my $afr=$ENV{AFR}; my $alr=$ENV{ALR}; my $sshre=join("|", grep { length } ($afr,$alr)); my $sre=length($sshre) ? eval { qr/$sshre/ } : undef;
    while (my $l=<STDIN>) {
      if ($l =~ /^(\d+\.\d+\.\d+\.\d+)\s.*?\[(\d\d)\/([A-Z][a-z]{2})\/(\d{4}):(\d\d):(\d\d)/ && $M{$3}) { ev($1, sprintf("%04d%02d%02d",$4,$M{$3},$2), sprintf("%04d-%02d-%02d %s:%s",$4,$M{$3},$2,$5,$6), "K_ACC"); next }
      next unless $sre && $l =~ /^([A-Z][a-z]{2}) +(\d\d?) (\d\d):(\d\d):\d\d / && $M{$1}; my ($mo,$d,$hh,$mi)=($M{$1},$2,$3,$4);
      next unless $l =~ $sre && $l =~ /from (\d+\.\d+\.\d+\.\d+)/; my $ip=$1; my $y=$cy; $y-- if $mo > $cm;
      ev($ip, sprintf("%04d%02d%02d",$y,$mo,$d), sprintf("%04d-%02d-%02d %s:%s",$y,$mo,$d,$hh,$mi), "K_SSH") }
    for my $ip (keys %row) { my $r=$row{$ip}; my $g = $aft{$ip} ? "R" : $same{$ip} ? "S" : (($r->[1] // "") eq "netscaler" && ($r->[2] // "") eq "" ? "A" : "N");
      my $kg = $g eq "A" ? "N" : $g; my $n = $g eq "R" ? $aft{$ip} : $g eq "S" ? $same{$ip} : $nod{$ip};
      my $k=join(", ", map { $kinds{$ip}{$kg}{$_} . " " . $ENV{$_} } sort keys %{$kinds{$ip}{$kg}});
      print join("\t", $g, $ip, $r->[0], $r->[2] // "", $r->[1] // "", $n, $last{$ip}{$kg}, $k, look($ip,$tone,$tnet,\%ct) ? 1 : 0, $r->[4] // "", $r->[5] // ""), "\n" }
  ' 2>/dev/null | sort -t "$(printf '\t')" -k1,1 -k6,6nr -k2,2 > "$WORK/block_seen.tsv"
  # Zeile je Adresse: Vorlage aus dem Katalog, Werte ohne Regex eingesetzt (Bemerkungen koennen & und \ enthalten).
  # 18.25: dahinter die Liste der geltenden Sperrzeile und der Vermerk zur Simple ACL der Adresse: Herkunft (Praefix), Ports, kleinste
  # Restlaufzeit, Summe der Hits. "keine Regel" nur bei Zeilen aus der Liste des Sperr-Scripts; eine Sperre aus der Datei des Betreibers
  # kann auf anderem Weg bestehen.
  block_rows() { awk -F'\t' -v g="$1" -v m="$(msg_raw "$2")" -v nf="$(msg_raw TRUST_NOTE_FRAG)" -v sacl="$WORK/sacl.tsv" -v sok="$SACL_OK" -v pfx="${QUICKCHECK_BLOCK_ACL_PREFIX:-}" \
      -v on="$BLOCKED_NAME" -v qn="$QCB_NAME" -v fsrc="$(msg_raw BLOCK_SRC_FRAG)" -v fon="$(msg_raw BLOCK_ACL_ON_FRAG)" -v foff="$(msg_raw BLOCK_ACL_OFF_FRAG)" \
      -v fq="$(msg_raw BLOCK_ACL_SRC_QCB_FRAG)" -v fo="$(msg_raw BLOCK_ACL_SRC_OTHER_FRAG)" -v frest="$(msg_raw BLOCK_ACL_REST_FRAG)" -v fnottl="$(msg_raw BLOCK_ACL_NOTTL_FRAG)" -v fany="$(msg_raw BLOCK_ACL_ANYPORT_FRAG)" -v fport="$(msg_raw BLOCK_ACL_PORT_FRAG)" '
      function fill(t, v, o, i, k) { o=""; while ((i=match(t, /%[1-6]/)) > 0) { k=substr(t, i+1, 1); o=o substr(t, 1, i-1) v[k]; t=substr(t, i+2) } return o t }
      FILENAME==sacl { if (tolower($2) != "deny" || $4 == "") next; a=$4; rn[a]++; hits[a]+=$3
        if ($6 == "") anyp[a]=1; else if (!((a SUBSEP $6) in seen)) { seen[a SUBSEP $6]=1; ports[a]=(ports[a] == "" ? $6 : ports[a] "+" $6) }
        if ($7+0 > 0) { if (!(a in ttl) || $7+0 < ttl[a]) ttl[a]=$7+0 }
        if (pfx != "" && index($1, pfx) == 1) q[a]=1; else o_[a]=1; next }
      index(g, $1) { note=""; if ($5 != "" && $5 != "netscaler") { v[1]=$5; note=fill(nf, v) } v[1]=sprintf("%-16s", $2); v[2]=$4 ($11 != "" ? " " $11 : ""); v[3]=note; v[4]=$6; v[5]=$7; v[6]=$8; line=fill(m, v)
        sn=($10 == "op" ? on : ($10 == "qcb" ? qn : "")); if (sn != "") { w[1]=sn; line=line fill(fsrc, w) }
        if (sok == 1) { if ($2 in rn) { w[1]=((($2 in q) && ($2 in o_)) ? fq "+" fo : (($2 in q) ? fq : fo)); if ($2 in anyp) w[2]=fany; else { x[1]=ports[$2]; w[2]=fill(fport, x) }
            if ($2 in ttl) { x[1]=int((ttl[$2] + 59) / 60); w[3]=fill(frest, x) } else w[3]=fnottl; w[4]=hits[$2]+0; line=line fill(fon, w) }
          else if ($10 == "qcb") line=line foff }
        print line }' "$WORK/sacl.tsv" "$WORK/block_seen.tsv"; }
  _bl_r=$(grep -c '^R' "$WORK/block_seen.tsv"); _bl_s=$(grep -c '^S' "$WORK/block_seen.tsv"); _bl_n=$(grep -c '^[NA]' "$WORK/block_seen.tsv"); _bl_a=$(grep -c '^A' "$WORK/block_seen.tsv")
  if [ "$_bl_r" -gt 0 ]; then BLOCK_LEAK=1; flag_red "$(msg BLOCK_LEAK_RED "$_bl_r")"
    block_rows R BLOCK_LEAK_ROW | head -20 | show 15 1; [ "$_bl_r" -gt 20 ] && out "          | $(msg BLOCK_MORE_DET "$((_bl_r - 20))")" 1
    out "          | $(msg BLOCK_LEAK_TODO_DET)" 1
    [ "$SACL_OK" -eq 1 ] && out "          | $(msg BLOCK_ACL_SNAPSHOT_DET)" 1
    # 18.22: jede Adresse des roten Befunds als Kategorie blocked_leak in die Adresslisten (vollstaendig, nicht nur die 20 im Report);
    # ein Durchlauf statt ip_note je Adresse. Adressen der Vertrauensliste gehen ueber ip_note und heissen dort trusted_blocked_leak.
    awk -F'\t' '$1=="R" && $9!=1 && $2 !~ /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|0\.|169\.254\.)/ { printf "blocked_leak\t%s\t%s\t%s\t%s|%s|\t\t\t\t\t\t\n", $2, $6, $8, $5, $4 }' "$WORK/block_seen.tsv" >> "$JIPS"
    awk -F'\t' '$1=="R" && $9==1 { print $2 "\t" $6 "\t" $8 }' "$WORK/block_seen.tsv" > "$WORK/block_trusted.tsv"
    while IFS="$(printf '\t')" read -r _ip _n _k; do [ -n "$_ip" ] && ip_note blocked_leak "$_ip" "$_n" "$_k"; done < "$WORK/block_trusted.tsv"
    fi
  if [ "$((_bl_s + _bl_n))" -gt 0 ]; then flag_yel "$(msg BLOCK_UNSURE_YEL "$((_bl_s + _bl_n))" "$_bl_s" "$_bl_n")"
    { block_rows S BLOCK_UNSURE_DAY_ROW; block_rows N BLOCK_UNSURE_NODATE_ROW; block_rows A BLOCK_UNSURE_ACL_ROW; } | head -20 | show 15 1
    [ "$((_bl_s + _bl_n))" -gt 20 ] && out "          | $(msg BLOCK_MORE_DET "$((_bl_s + _bl_n - 20))")" 1
    # 18.25: Hinweis je Gruppe statt eines Sammeltexts mit festem Dateinamen
    [ "$_bl_s" -gt 0 ] && out "          | $(msg BLOCK_UNSURE_DAY_TODO_DET)" 1
    [ "$((_bl_n - _bl_a))" -gt 0 ] && out "          | $(msg BLOCK_UNSURE_NODATE_TODO_DET)" 1
    [ "$_bl_a" -gt 0 ] && out "          | $(msg BLOCK_UNSURE_ACL_TODO_DET)" 1
    [ "$SACL_OK" -eq 1 ] && out "          | $(msg BLOCK_ACL_SNAPSHOT_DET)" 1; fi
fi
# 18.25: Adressen aus der Liste des Sperr-Scripts ohne aktive Simple ACL. Nach Ablauf der Laufzeit gibt es die Regel nicht mehr; INFO.
case "$QCB_STATE" in off|missing|ignored|0) ;; *)
  if [ "$SACL_OK" -eq 1 ]; then
    _qnr=$(awk -F'\t' -v a="$WORK/sacl.tsv" 'FILENAME==a { if (tolower($2) == "deny") r[$4]=1; next } $5=="qcb" && $1 !~ /\// && !($1 in d) { d[$1]=1; t++; if (!($1 in r)) n++ } END { printf "%d %d", n, t }' "$WORK/sacl.tsv" "$BLOCKED_TAB")
    [ "${_qnr%% *}" -gt 0 ] && inf "$(msg BLOCK_QCB_NORULE_INFO "${_qnr%% *}" "${_qnr##* }" "$QCB_NAME")" 1
  fi ;;
esac
# Eintraege ohne Sperrdatum (18.21): eigener gelber Befund, damit der Mangel zaehlt und im Vergleich mit dem letzten Lauf erscheint
if [ "${BLOCKED_NODATE_ALL:-0}" -gt 0 ]; then
  flag_yel "$(msg BLOCK_NODATE_YEL "${BLOCKED_NODATE_ALL}" "${BLOCKED_NODATE_TXT}" "$( [ "${BLOCKED_NODATE_MORE:-0}" -gt 0 ] && msg HDR_BLOCKED_NODATE_MORE_FRAG "${BLOCKED_NODATE_MORE}")")"
  out "          | $(msg BLOCK_NODATE_TODO_DET)" 1
fi
prof_mark b4-blocked
# Vertraute Adressen (18.1 kompakt): ein Block, eine Zeile je Adresse, Pruefabsatz einmal; ohne Verdict-Wirkung (TRUST_LEVEL=yellow: als Gelb).
# Einmalige Warnung: Adresse steht neu in trusted_ips, die kumulierte Liste fuehrte sie bisher als Angreifer und hat noch keine trusted_-Zeile.
if [ -s "$TRUST_EVENTS" ]; then
  _cumt="$(dirname "${OUTFILE:-.}")/ns_quickcheck_observed_ips.tsv"
  cut -f1 "$TRUST_EVENTS" | sort -u > "$WORK/trust_ips.txt"; TRUST_COUNT=$(grep -c . "$WORK/trust_ips.txt")
  _tunl=0; _tlim=0; : > "$WORK/trust_rows.txt"; : > "$WORK/trust_switch.txt"
  while read -r _tip; do
    _ti=$(trusted_info "$_tip"); _tb=${_ti#*|}; _tm=${_ti%%|*}
    if [ -n "$_tb" ]; then _tlim=$((_tlim + 1)); _tv="$(msg TRUST_UNTIL_FRAG "$_tb")"; else _tunl=$((_tunl + 1)); _tv="$(msg TRUST_UNLIMITED_FRAG)"; fi
    _tc=$(grep "^$_tip	" "$TRUST_EVENTS" | cut -f2 | sort | uniq -c | awk '{ c=$1; $1=""; sub(/^ /,""); printf "%s%s%s", (NR>1 ? "; " : ""), $0, (c>1 ? " (" c "x)" : "") }')
    printf '%s\t%s\t%s\t%s\n' "$_tip" "$_tc" "$_tv" "$( [ -n "$_tm" ] && msg TRUST_NOTE_FRAG "$_tm" )" >> "$WORK/trust_rows.txt"
    if [ -f "$_cumt" ] && grep -v '^#' "$_cumt" | awk -F'\t' -v i="$_tip" '$2==i && $1 ~ /^trusted_/ { t=1 } $2==i && $1 !~ /^trusted_/ { a=1 } END { exit (a && !t) ? 0 : 1 }'; then
      _pc=$(grep -v '^#' "$_cumt" | awk -F'\t' -v i="$_tip" '$2==i && $1 !~ /^trusted_/ { print $1 }' | sort -u | tr '\n' ',' | sed 's/,$//'); printf '%s (%s) ' "$_tip" "$_pc" >> "$WORK/trust_switch.txt"; fi
  done < "$WORK/trust_ips.txt"
  if [ -s "$WORK/trust_switch.txt" ]; then flag_yel "$(msg TRUST_LISTED_BEFORE_YEL "$(tr -cd '(' < "$WORK/trust_switch.txt" | wc -c | tr -d ' ')" "$(cat "$WORK/trust_switch.txt")")"; fi
  flag_tru "$(msg TRUST_ACTIVE_TRU "$TRUST_COUNT" "$_tunl" "$_tlim")"; TRUST_COUNT=$(grep -c . "$WORK/trust_ips.txt")   # flag_tru zaehlt einen Block, gezaehlt werden Adressen
  awk -F'\t' '{ printf "%-16s %s  %s%s\n", $1, $2, $3, $4 }' "$WORK/trust_rows.txt" | show 10 1
  out "          | $(msg TRUST_CHECK_DET)" 1
fi
prof_mark b4-trust; hdr "$(msg HDR_BLOCK5)"
# =============================================================================
for p in $PAYLOAD_PATHS; do
  [ -e "$ROOT/$p" ] || continue
  echo "/$p" | filter_wl "$WL_PATH" | grep -q . || continue
  case "$p" in var/tmp/.host) head -c 4 "$ROOT/$p" 2>/dev/null | grep -q 'ELF' || { flag_yel "$(msg CHECK_HOSTFILE_NOT_ELF_YEL "$p")"; continue; } ;; esac
  _md=$(fmtdate "$(mtime_of "$ROOT/$p")"); flag_red "$(msg CHECK_PAYLOAD_PATH_RED "$p" "$_md" "$(ioc_src path "$p")")"; COMPROMISE=1
done
WD=""; for d in $WEB_DIRS; do [ -d "$ROOT/$d" ] && WD="$WD $ROOT/$d"; done
if [ -n "$WD" ]; then
  WS=$(find $WD -type f \( -name '.ctxs*' -o -name '*.receiver' -o -name '*.receiver.*' -o -name '.slap*' -o -name '.local_journal*' \) 2>/dev/null | filter_wl "$WL_PATH")
  [ -n "$WS" ] && { flag_red "$(msg CHECK_WEBSHELL_NAMES_RED)"; echo "$WS" | show 10 1; COMPROMISE=1; }
  PHP=$(find $WD -type f -name '*.php' ! -path '*/admin_ui/*' ! -path '*/websocketd/*' ! -path '*/ns_gui/*' 2>/dev/null | filter_wl "$WL_PATH" | head -20)
  [ -n "$PHP" ] && { flag_red "$(msg CHECK_PHP_OUTSIDE_RED)"; echo "$PHP" | show 10 1; COMPROMISE=1; }
  # Upgrade-Zeitpunkt aus nsinstall.log: Dateien bis 30 min nach dem letzten Upgrade gelten als Upgrade-Aenderung
  UPG=""; _nsi="$ROOT/var/log/nsinstall.log"; [ -f "$_nsi" ] || _nsi="$ROOT/var/nsinstall/nsinstall.log"
  if [ -f "$_nsi" ]; then UPG=$(mtime_of "$_nsi"); [ -n "$UPG" ] && inf "$(msg CHECK_LAST_UPGRADE "$(fmtdate "$UPG")")" 1; fi
  if [ -n "$BOOT" ]; then
    # Liste "mtime<TAB>pfad" der seit Boot (plus 15 min) geaenderten Web-Dateien, ohne das Upgrade-Fenster (nsinstall.log plus 30 min)
    if [ -n "$MANIFEST" ] && [ -f "$MANIFEST" ]; then
      awk -F'\t' -v b="$BOOT" -v u="${UPG:-0}" -v dirs="$(echo $WEB_DIRS | sed 's/ /|/g')" 'NR>1 && $2=="f" && ($7+0) > (b+900) && !(u>0 && ($7+0) >= u-60 && ($7+0) <= u+1800) && $1 ~ "^/(" dirs ")/" {print $7"\t"$1}' "$MANIFEST" > "$WORK/neww.txt"
    else
      AGE=$(( (NOW - BOOT) / 60 - 15 )); [ "$AGE" -gt 0 ] || AGE=1
      find $WD -type f -mmin -"$AGE" 2>/dev/null | UPG="${UPG:-0}" perl -ne 'chomp; @s=stat($_); next unless @s; next if $ENV{UPG}>0 && $s[9] >= $ENV{UPG}-60 && $s[9] <= $ENV{UPG}+1800; print "$s[9]\t$_\n"' > "$WORK/neww.txt"
    fi
    # Whitelist anwenden: Verzeichnisregeln (enden mit /) decken keinen Code ab; Dateiregeln auf Code gelten nur mit Pin
    CODE_RE='\.(js|php|pl|sh|cgi|py)$|/plugins\.xml$'
    WL_WEB_NOCODE=$(printf '%s' "$WL_WEBFILE" | tr '|' '\n' | grep -viE '\\?\.(js|php|pl|sh|cgi|py)\$$|plugins\\?\.xml\$$' | tr '\n' '|' | sed 's/|$//')
    awk -F'\t' '{print $2}' "$WORK/neww.txt" | { grep -viE "$CODE_RE" | filter_wl "$WL_WEBFILE"; awk -F'\t' '{print $2}' "$WORK/neww.txt" | grep -iE "$CODE_RE" | awk -v pins="$WL_WEBPIN" 'BEGIN { while ((getline l < pins) > 0) { split(l, f, "\t"); re[++n]=f[1] } } { keep=1; for (i=1;i<=n;i++) if ($0 ~ re[i]) keep=0; if (keep) print }'; } | sort -u > "$WORK/neww_paths.txt"
    # Hash-Pins: freigegebene Datei mit anderem Hash ist wieder ein Befund
    if [ -s "$WL_WEBPIN" ]; then
      awk -F'\t' '{print $2}' "$WORK/neww.txt" | while IFS= read -r _wp; do
        while IFS="$(printf '\t')" read -r _re _h; do
          if echo "$_wp" | grep -qE "$_re"; then _f="$ROOT$_wp"; [ -f "$_f" ] || continue; _hh=$(sha256 -q "$_f" 2>/dev/null || sha256sum "$_f" 2>/dev/null | cut -c1-64)
            [ "$_hh" = "$_h" ] || { echo "$_wp"; printf '%s\t%s\n' "$_wp" "$_hh" >> "$WORK/wl_pinfail.txt"; }; fi; done < "$WL_WEBPIN"; done | sort -u >> "$WORK/neww_paths.txt"
      sort -u "$WORK/neww_paths.txt" -o "$WORK/neww_paths.txt"
      [ -s "$WORK/wl_pinfail.txt" ] && flag_yel "$(msg CHECK_PIN_MISMATCH_YEL "$(grep -c . "$WORK/wl_pinfail.txt")")" && cut -f1 "$WORK/wl_pinfail.txt" | show 5 1
    fi
    NNEW=$(grep -c . "$WORK/neww_paths.txt")
    if [ "$NNEW" -gt 0 ]; then
      # Burst-Regel: liegen alle Aenderungen innerhalb von 30 s, ist es ein Rewrite (Theme, Upgrade-Nachlauf)
      grep -F -f "$WORK/neww_paths.txt" "$WORK/neww.txt" | awk -F'\t' 'NR==1{mn=$1;mx=$1} {if($1<mn)mn=$1; if($1>mx)mx=$1} END{print mn"\t"mx}' > "$WORK/neww_span.txt"
      MN=$(cut -f1 "$WORK/neww_span.txt"); MX=$(cut -f2 "$WORK/neww_span.txt")
      if [ "$NNEW" -ge 5 ] && [ -n "$MN" ] && [ $((MX - MN)) -le 30 ]; then
        inf "$(msg CHECK_WEB_BURST "$NNEW" "$(fmtdate "$MN")" "$((MX - MN))")" 1
        head -3 "$WORK/neww_paths.txt" | show 3
      else
        if [ "$NNEW" -ge 20 ]; then flag_yel "$(msg CHECK_WEB_MANY_YEL "$NNEW" "$(( (MX - MN) / 60 ))")"
        else flag_yel "$(msg CHECK_WEB_FEW_YEL "$NNEW")"; fi
        # alle nicht freigegebenen Dateien mit Aenderungszeit, neueste zuerst; ab 20 je Verzeichnis gruppiert (Code bleibt einzeln)
        grep -F -f "$WORK/neww_paths.txt" "$WORK/neww.txt" | sort -rn | CODE_RE="$CODE_RE" MSG_GROUP="$(msg_raw CHECK_WEB_DIR_GROUP_ROW)" perl -MPOSIX -e '
          my (@l,%n,%mn,%mx,%done); my $code=$ENV{CODE_RE};
          while (<STDIN>) { chomp; my ($t,$p)=split /\t/; next unless defined $p; (my $d=$p) =~ s{/[^/]*$}{}; $n{$d}++; $mn{$d}=$t if !defined $mn{$d} || $t<$mn{$d}; $mx{$d}=$t if !defined $mx{$d} || $t>$mx{$d}; push @l,[$t,$p,$d,($p =~ /$code/i ? 1 : 0)] }
          for my $e (@l) { my ($t,$p,$d,$c)=@$e;
            if ($n{$d} >= 20 && !$c) { next if $done{$d}++; my $g=$ENV{MSG_GROUP}; my @v=($d, $n{$d}, strftime("%Y-%m-%d %H:%M", localtime $mn{$d}), strftime("%Y-%m-%d %H:%M", localtime $mx{$d})); for my $i (1..4) { $g =~ s/%$i/$v[$i-1]/ } printf "%d\t%s\n", $mx{$d}, $g }
            else { printf "%d\t%s  %s\n", $t, strftime("%Y-%m-%d %H:%M", localtime $t), $p } }' 2>/dev/null | sort -rn | cut -f2- > "$WORK/neww_show.txt"
        [ -s "$WORK/neww_show.txt" ] || awk -F'\t' '{ print $2 }' "$WORK/neww.txt" | grep -F -f "$WORK/neww_paths.txt" > "$WORK/neww_show.txt"
        # alle Zeilen in Report und Terminal (DETAIL_MAX in der Config begrenzt die Anzeige, der Report bleibt vollstaendig)
        show 0 1 < "$WORK/neww_show.txt"
        _wfirst=$(grep -F -f "$WORK/neww_paths.txt" "$WORK/neww.txt" | cut -f1 | sort -n | head -1); _wlast=$(grep -F -f "$WORK/neww_paths.txt" "$WORK/neww.txt" | cut -f1 | sort -n | tail -1)
        # Einordnung ueber ALLE geaenderten Dateien, nicht nur die angezeigten
        _wout=$(grep -vcE '^/var/netscaler/logon/themes/|favicon\.ico$|/images/' "$WORK/neww_paths.txt"); _wphp=$(grep -ciE '\.php$' "$WORK/neww_paths.txt")
        _wexec=$(grep -iE '\.(js|php|pl|sh|cgi|py)$|/plugins\.xml$' "$WORK/neww_paths.txt" | grep -vciE '\.php$'); _wexecl=$(grep -iE '\.(js|pl|sh|cgi|py)$|/plugins\.xml$' "$WORK/neww_paths.txt" | head -5)
        out "          | $(msg CHECK_WEB_WHEN_DET "$( [ -n "$_wfirst" ] && fmtdate "$_wfirst" || echo ?)" "$( [ -n "$_wlast" ] && fmtdate "$_wlast" || echo ?)" "$(fmtdate "$BOOT")")" 1
        if [ "${_wphp:-0}" -gt 0 ] && [ "${PHP_ANOM:-0}" -ge "${PHP_ANOMALY_MIN:-3}" ] && [ "$VULN63" -eq 1 ]; then TRACES=1; COMPROMISE=1; flag_red "$(msg CHECK_PHP2SHELL_RED)"; out "          | $(msg CHECK_PHP2SHELL_TODO_DET)" 1; fi
        if [ "${_wphp:-0}" -gt 0 ]; then out "          | $(msg CHECK_WEB_RESULT_PHP_DET "$_wphp")" 1
        elif [ "${_wout:-0}" -gt 0 ]; then out "          | $(msg CHECK_WEB_RESULT_OUTSIDE_DET "$_wout")" 1
        elif [ "${_wexec:-0}" -gt 0 ]; then out "          | $(msg CHECK_WEB_RESULT_EXEC_DET "$_wexec")" 1
        else out "          | $(msg CHECK_WEB_RESULT_THEME_DET)" 1; fi
        if [ "${_wexec:-0}" -gt 0 ]; then out "          | $(msg CHECK_WEB_CODE_DET)" 1; grep -iE "$CODE_RE" "$WORK/neww_paths.txt" | head -5 | show 5 1; fi
        out "          | $(msg CHECK_WEB_TODO1_DET)" 1
        out "          | $(msg CHECK_WEB_TODO2_DET)" 1
        [ "${_wphp:-0}" -gt 0 ] || [ "${_wout:-0}" -gt 0 ] && out "          | $(msg CHECK_WEB_TODO3_DET)" 1
      fi
    else grn "$(msg CHECK_WEB_NONE_OK)"; fi
  fi
fi
if [ -f "$ETC_HTTPD" ] && [ -n "$BOOT" ]; then
  HM=$(mtime_of "$ETC_HTTPD"); HMOFF=0
  if [ -n "$HM" ] && { [ "$HM" -lt $((BOOT - 60)) ] || [ "$HM" -gt $((BOOT + 900)) ]; } && [ $((NOW - HM)) -lt 1209600 ]; then HMOFF=1; fi
  # Stock 14.1 hat AddType application/x-httpd-php (Admin-UI). Befund nur: Aliase in Gateway-Pfade,
  # PHP-Handler oder -Flags innerhalb von Directory/Location-Bloecken fuer logon, vpn, epa.
  HH=$(awk -v roots="$STOCK_ALIAS_ROOTS" 'BEGIN{IGNORECASE=1; inb=0}
       /^[[:space:]]*#/ {next}
       /<(Directory|Location|DirectoryMatch|LocationMatch)[^>]*(logon|\/vpns?|\/epa)/ {inb=1}
       /<\/(Directory|Location|DirectoryMatch|LocationMatch)>/ {inb=0}
       /(Alias|AliasMatch|ScriptAlias)[[:space:]]+\^?\/(vpns?|logon|epa)\// { tgt=$NF; gsub(/["'"'"']/, "", tgt); ok=0; n=split(roots, r, " "); for (i=1;i<=n;i++) if (index(tgt, r[i])==1) ok=1; if (!ok) print NR": "$0; next }
       inb && /(AddHandler|AddType|SetHandler).*php|php_flag|php_admin_value|php_value/ {print NR": "$0}' "$ETC_HTTPD" 2>/dev/null)
  if [ -n "$HH" ]; then
    [ "$HMOFF" = 1 ] && flag_red "$(msg CHECK_HTTPD_CHANGED_RED "$(fmtdate "$HM")")"
    [ "$HMOFF" = 1 ] || flag_red "$(msg CHECK_HTTPD_CONTENT_RED)"
    echo "$HH" | show 5 1; COMPROMISE=1
  elif [ "$HMOFF" = 1 ]; then
    flag_yel "$(msg CHECK_HTTPD_CHANGED_YEL "$(fmtdate "$HM")")"
    out "          | $(msg CHECK_HTTPD_WHAT_DET)" 1
    out "          | $(msg CHECK_HTTPD_HARMLESS_DET)" 1
  fi
fi
CRON=$(state_or crontab_root crontab -l | grep -vE "$ALLOWED_CRON_RE" | filter_wl "$WL_CRON")
[ -n "$CRON" ] && { flag_yel "$(msg CHECK_CRON_ROOT_YEL)"; echo "$CRON" | show 5 1
  if [ -n "$CRONLOGS" ]; then echo "$CRON" | awk '{ for (i=6;i<=NF;i++) printf "%s%s", $i, (i<NF ? " " : "\n") }' | while IFS= read -r _cmd; do _k=$(echo "$_cmd" | awk '{print $1}'); _last=$(catlogs $CRONLOGS | grep -aF -- "$_k" | tail -1 | cut -c1-15); out "$(msg CHECK_CRON_LASTRUN_DET "          | $_k" "${_last:-$(msg CHECK_CRON_NOT_IN_WINDOW)}")" 1; done; fi }
NOB=$(state_or crontab_nobody crontab -l -u nobody | grep -viE '^#|no crontab|^[[:space:]]*$' | grep -c .)
[ "${NOB:-0}" -gt 0 ] && { flag_red "$(msg CHECK_CRON_NOBODY_RED "$NOB")"; COMPROMISE=1; }
state_or sockstat_4l sockstat -4l | awk 'NR>1{print $2" "$1" "$6}' | grep -E "$SUSPECT_LISTENER_RE" | filter_wl "$WL_LISTENER" > "$WORK/ls_all.txt"
if [ -n "$KNOWN_LISTENER_RE" ]; then grep -vE "$KNOWN_LISTENER_RE" "$WORK/ls_all.txt" > "$WORK/ls_unk.txt"; else cp "$WORK/ls_all.txt" "$WORK/ls_unk.txt"; fi
LS_EXT=$(grep -vE ' 127\.0\.0\.1:[0-9]+$| \[?::1\]?:[0-9]+$' "$WORK/ls_unk.txt")
LS_LO=$(grep -E ' 127\.0\.0\.1:[0-9]+$| \[?::1\]?:[0-9]+$' "$WORK/ls_unk.txt")
[ -n "$LS_EXT" ] && { flag_red "$(msg CHECK_LISTENER_EXT_RED)"; echo "$LS_EXT" | show 5 1; COMPROMISE=1; }
[ -n "$LS_LO" ] && { flag_yel "$(msg CHECK_LISTENER_LO_YEL)"; echo "$LS_LO" | show 5 1; }
# verdaechtige Prozesse (SUSPECT_PROC_RE) mit Parent-Pruefung; Prozessliste online per ps, offline aus state/ps_lstart.txt
if [ -n "$SUSPECT_PROC_RE" ]; then
  state_or ps_lstart ps -axo pid,ppid,user,lstart,command > "$WORK/psall.txt"
  grep -aE "$SUSPECT_PROC_RE" "$WORK/psall.txt" | grep -av 'grep' > "$WORK/sp.txt"
  if [ -s "$WORK/sp.txt" ]; then
    while read -r _pid _ppid _rest; do
      _pc=$(awk -v p="$_ppid" '$1==p {for(i=9;i<=NF;i++) printf "%s ", $i; print ""; exit}' "$WORK/psall.txt")
      if [ -n "$SUSPECT_PROC_PARENT_OK_RE" ] && echo "$_pc" | grep -qE "$SUSPECT_PROC_PARENT_OK_RE"; then
        inf "$(msg CHECK_MONITOR_STOCK "$_pid" "$_pc")" 1
      else
        case "$_pc" in
          *cron*) flag_yel "$(msg CHECK_SUSPECT_PROC_CRON_YEL "$_pid" "$_ppid")" ;;
          *)      flag_red "$(msg CHECK_SUSPECT_PROC_RED "$_pid" "${_pc:-$(msg CHECK_UNKNOWN)}")"; COMPROMISE=1 ;;
        esac
        grep -aE "^[[:space:]]*$_pid[[:space:]]" "$WORK/psall.txt" | show 2 1
      fi
      # Kindprozesse des Monitor-Scripts: Shell oder Downloader = Ausfuehrung der Injection
      if [ -n "$SUSPECT_PROC_CHILD_RE" ]; then
        awk -v p="$_pid" '$2==p {for(i=9;i<=NF;i++) printf "%s ", $i; print ""}' "$WORK/psall.txt" | grep -aE "$SUSPECT_PROC_CHILD_RE" > "$WORK/spc.txt"
        if [ -s "$WORK/spc.txt" ]; then
          flag_red "$(msg CHECK_MONITOR_CHILD_RED "$_pid")"; COMPROMISE=1
          show 3 1 < "$WORK/spc.txt"
        fi
      fi
    done < "$WORK/sp.txt"
  fi
fi
# Hashes von Systemdateien (STOCK_HASH_FILES); Bewertung nur, wenn STOCK_FILE_HASHES einen Wert fuer Pfad und Build hat
# 18.28: Stock-Stand "absent" (Datei, die der Build nicht mehr ausliefert): fehlt sie, ist das der erwartete Stand; existiert sie, ist das
# Gelb. Fehlt eine Datei ohne Eintrag fuer den Build, steht das als INFO im Report statt gar nicht. Offline nur, wenn das Verzeichnis
# der Datei im Snapshot liegt; sonst sagt das Fehlen nichts.
for _hf in $STOCK_HASH_FILES; do
  _p="$ROOT/$_hf"
  _exp=$(echo "$STOCK_FILE_HASHES" | tr ' ' '\n' | grep -E "^$_hf::([0-9a-f]{64}|absent)::$BUILD$" | cut -d: -f3)
  if [ ! -f "$_p" ]; then
    if [ "$MODE" = offline ] && [ ! -d "$(dirname "$_p")" ]; then continue; fi
    if [ "$_exp" = absent ]; then grn "$(msg CHECK_HASH_ABSENT_OK "$_hf" "$BUILD")"; else inf "$(msg CHECK_HASH_FILE_MISSING "$_hf" "$BUILD")" 1; fi
    continue
  fi
  _h=$(sha256_of "$_p" 2>/dev/null); [ -n "$_h" ] || continue
  if [ "$_exp" = absent ]; then flag_yel "$(msg CHECK_HASH_PRESENT_YEL "$_hf" "$BUILD" "$(fmtdate "$(mtime_of "$_p")")" "$_h")"
  elif [ -z "$_exp" ]; then inf "$(msg CHECK_HASH_NO_STOCK "$_hf" "$_h" "$BUILD")" 1
  elif [ "$_exp" = "$_h" ]; then grn "$(msg CHECK_HASH_STOCK_OK "$_hf" "$BUILD")"
  else flag_red "$(msg CHECK_HASH_MISMATCH_RED "$_hf" "$BUILD" "$_h")"; COMPROMISE=1; fi
done
# ausgehende Verbindungen gegen Payload-Hosts und bekannte Angreifer-Adressen
OUTRE=""; [ -n "$HOSTS" ] && OUTRE=$(echo "$HOSTS" | awk '{ v=$0; gsub(/\./, "\\.", v); if (v ~ /^[0-9\\.]+$/) v = "(^|[^0-9.])" v "([^0-9.]|$)"; s = s (s ? "|" : "") v } END { printf "%s", s }')
[ -n "$ATTACKER_IP_RE" ] && OUTRE="${OUTRE:+$OUTRE|}$ATTACKER_IP_RE"
[ -n "$ATTACKER_DOM_RE" ] && OUTRE="${OUTRE:+$OUTRE|}$ATTACKER_DOM_RE"
if [ -n "$OUTRE" ]; then
  state_or sockstat_4c sockstat -4c > "$WORK/conn.txt"; state_or netstat_an netstat -an >> "$WORK/conn.txt"
  OC=$(grep -aiE "$OUTRE" "$WORK/conn.txt" | sort -u)
  [ -n "$OC" ] && { flag_red "$(msg CHECK_OUTBOUND_RED)"; echo "$OC" | show 5 1; COMPROMISE=1
    echo "$OC" | grep -oE "$OUTRE" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort -u | while read -r _ip; do ip_note outbound_hit "$_ip" 1 "sockstat/netstat"; done; }
fi
# Service-Konten (18.25): SERVICE_USERS aus der Config und der CLI_USER dieses Verfahrens. svc_pol.txt: Command-Policies, die in ns.conf
# oder ns.conf.0 an ein Service-Konto gebunden sind, dazu wie bisher cp_<CLI_USER>_ro.
# svc_split <ziel-konto> <ziel-policy> <ziel-rest>: Diff-Zeilen von stdin aufteilen. Konto- und Bindungszeilen eines Service-Kontos sind
# INFO; die Bindung an superuser nicht, sie bleibt im Rest und damit beim bisherigen Befund. Zeilen zu einer Command-Policy eines
# Service-Kontos gehen in die Policy-Datei (Gelb). Namen werden als Text verglichen, nicht als Muster.
NSCONF0="$(dirname "$NSCONF")/ns.conf.0"
# 18.26: ohne Klammergruppe am Zeilenanfang. Die Shell der Appliance stuerzt beim Parsen ab, wenn ein Befehl auf oberster Ebene mit
# { ...; } beginnt und eine Pipe folgt (Betreiber-Lauf 18.25, 02.12.2026); innerhalb von if-Bloecken und Funktionen laeuft dieselbe Form.
printf '%s\n' "${SERVICE_USERS:-}" | tr ' ,;' '\n\n\n' > "$WORK/svc_users.tmp"; printf '%s\n' "${CLI_USER:-}" >> "$WORK/svc_users.tmp"
grep . "$WORK/svc_users.tmp" | sort -u > "$WORK/svc_users.txt"
cat "$NSCONF" "$NSCONF0" 2>/dev/null | awk -v su="$WORK/svc_users.txt" 'FILENAME==su { u[$0]=1; next } $1=="bind" && $2=="system" && $3=="user" { n=$4; gsub(/"/, "", n); pl=$5; gsub(/"/, "", pl); if ((n in u) && pl != "") print pl }' "$WORK/svc_users.txt" - > "$WORK/svc_pol.tmp"
[ -n "${CLI_USER:-}" ] && echo "cp_${CLI_USER}_ro" >> "$WORK/svc_pol.tmp"
sort -u "$WORK/svc_pol.tmp" > "$WORK/svc_pol.txt"
svc_split() { : > "$1"; : > "$2"; : > "$3"
  awk -v su="$WORK/svc_users.txt" -v sp="$WORK/svc_pol.txt" -v o1="$1" -v o2="$2" -v o3="$3" 'FILENAME==su { u[$0]=1; next } FILENAME==sp { p[$0]=1; next }
    { n=$5; gsub(/"/, "", n)
      if ($3=="system" && $4=="user" && (n in u)) { pl=$6; gsub(/"/, "", pl); if ($2=="bind" && pl=="superuser") print > o3; else print > o1; next }
      if ($3=="system" && $4=="cmdPolicy" && (n in p)) { print > o2; next }
      print > o3 }' "$WORK/svc_users.txt" "$WORK/svc_pol.txt" -; }
ALLOWRE=$(echo "$ALLOWED_SYSTEM_USERS" | tr ' ' '\n' | grep -v '^$' | sed 's/.*/^&$/' | tr '\n' '|' | sed 's/|$//')
SU=$(grep -E '^add system user ' "$NSCONF" | awk '{print $4}' | tr -d '"' | grep -vx nsroot | awk -v su="$WORK/svc_users.txt" 'FILENAME==su { u[$0]=1; next } !($0 in u)' "$WORK/svc_users.txt" - | filter_wl "${ALLOWRE:+$ALLOWRE}${ALLOWRE:+${WL_USER:+|}}$WL_USER" | tr '\n' ' ' | sed 's/ $//')
[ -n "$SU" ] && flag_yel "$(msg CHECK_LOCAL_USERS_YEL "$SU")"
grep -E '^add system user ' "$NSCONF" | grep -qw sec_monitor && { flag_red "$(msg CHECK_SEC_MONITOR_RED)"; COMPROMISE=1; }
grep -qiE 'defaultEPAGroup[[:space:]]+"?NO_AUTH' "$NSCONF" && { flag_red "$(msg CHECK_EPA_NOAUTH_RED)"; COMPROMISE=1; }
SHP=$(state_or ls_bin_sh ls -lL /bin/sh | awk 'NR==1{print $1}')
case "$SHP" in *s*) flag_red "$(msg CHECK_SH_SETUID_RED "$SHP")"; COMPROMISE=1 ;; esac
# gespeicherte Aenderungen seit dem vorletzten Save: ns.conf.0 gegen ns.conf, nur sicherheitsrelevante Objekte
if [ -f "$NSCONF0" ]; then
  SECRE='^(add|rm|bind|unbind) system (user|group|cmdPolicy)|^(add|set|bind|unbind) authentication|^bind (vpn|authentication) vserver .* -policy|^(add|set) vpn (sessionAction|sessionPolicy|epaProfile)|^(add|set|bind) aaa |defaultEPAGroup|^(add|set) ns (ip|tcpParam)|^set ns param|^(add|bind) responder (policy|global)'
  norm_sec() { grep -E "$SECRE" | sed -E -e 's/ -devno [0-9]+//g' -e 's/ -(password|passwd|keyValue|secret|radKey|ldapBindDnPassword|sharedSecret) [^ ]+/ -\1 <secret>/g' -e 's/ -encrypted( -encryptmethod ENCMTHD_[0-9]+)?( -kek)?( -suffix [^ ]+)?//g' -e 's/(^| )[0-9a-fA-F]{48,}( |$)/\1<secret>\2/g' -e 's/[[:space:]]+/ /g' | sort -u; }
  norm_sec < "$NSCONF0" > "$WORK/sec0.txt"; norm_sec < "$NSCONF" > "$WORK/sec1.txt"
  diff "$WORK/sec0.txt" "$WORK/sec1.txt" 2>/dev/null | grep -E '^[<>]' > "$WORK/sd_all.txt"
  # Zeilen zu Service-Konten (Konto, Bindung) sind Info und bleiben sichtbar; Zeilen zu ihren Command-Policies sind Gelb (18.25)
  svc_split "$WORK/sd_svc.txt" "$WORK/sd_pol.txt" "$WORK/sd.txt" < "$WORK/sd_all.txt"
  _dmap() { awk -v r="$(msg CHECK_DIFF_REMOVED)" -v a="$(msg CHECK_DIFF_ADDED)" '/^< / { print r " " substr($0,3); next } /^> / { print a " " substr($0,3); next } { print }'; }
  if [ -s "$WORK/sd_svc.txt" ]; then
    inf "$(msg CHECK_SVC_USER_CHANGED "$(awk '{ n=$5; gsub(/"/, "", n); if (!(n in d)) { d[n]=1; printf "%s%s", (c++ ? ", " : ""), n } }' "$WORK/sd_svc.txt")" "$(grep -c . "$WORK/sd_svc.txt")")" 1
    _dmap < "$WORK/sd_svc.txt" | show 8 1
  fi
  if [ -s "$WORK/sd_pol.txt" ]; then
    flag_yel "$(msg CHECK_SVC_POLICY_YEL "$(grep -c . "$WORK/sd_pol.txt")" "$(fmtdate "$(mtime_of "$NSCONF0")")" "$(fmtdate "$(mtime_of "$NSCONF")")")"
    _dmap < "$WORK/sd_pol.txt" | show 8 1
  fi
  SD=$(cat "$WORK/sd.txt")
  NSD=$(echo "$SD" | grep -c .)
  if [ "$NSD" -gt 0 ]; then
    T0=$(fmtdate "$(mtime_of "$NSCONF0")"); T1=$(fmtdate "$(mtime_of "$NSCONF")")
    if echo "$SD" | grep -qE '^> (add|bind) system (user|group)|^< bind (vpn|authentication) vserver .* -policy|^< (add|set) vpn epaProfile|^> .*defaultEPAGroup.*NO_AUTH|^> add ns ip .* -mgmtAccess ENABLED'; then
      flag_red "$(msg CHECK_SAVED_DIFF_RED "$NSD" "$T0" "$T1")"; COMPROMISE=1
    else flag_yel "$(msg CHECK_SAVED_DIFF_YEL "$NSD" "$T0" "$T1")"; fi
    echo "$SD" | awk -v r="$(msg CHECK_DIFF_REMOVED)" -v a="$(msg CHECK_DIFF_ADDED)" '/^< / { print r " " substr($0,3); next } /^> / { print a " " substr($0,3); next } { print }' | show 8 1
  else grn "$(msg CHECK_SAVED_DIFF_NONE_OK)"; fi
fi
# ungespeicherte Config-Aenderungen (CLI-Ebene, Normalisierung wie ns_snapshot V5)
if [ "$CLI_MODE" != none ]; then
  norm_cfg() {
    grep -vE '^#|^[[:space:]]*$|^ Done$' \
    | sed -E -e 's/ -devno [0-9]+//g' \
             -e 's/ -(keyValue|password|passwd|secret|radKey|ldapBindDnPassword|sharedSecret|preSharedKey|authKey|privKey|encryptionKey|hashedPassword|kerberosPassword|radiusKey|tacacsKey) [^ ]+/ -\1 <secret>/g' \
             -e 's/ -passphrase [^ ]+/ -passphrase <secret>/g' \
             -e 's/ -inform [Pp][Ff][Xx]/ -inform PFX/g' -e 's/ -inform [Pp][Ee][Mm]/ -inform PEM/g' -e 's/ -inform [Dd][Ee][Rr]/ -inform DER/g' \
             -e 's/ -inform PFX ([^- ][^ ]*)/ -inform PFX <secret>/g' \
             -e 's/ -encrypted( -encryptmethod ENCMTHD_[0-9]+)?( -kek)?( -suffix [^ ]+)?//g' \
             -e 's/(^| )[0-9a-fA-F]{48,}( |$)/\1<secret>\2/g' \
             -e 's/[[:space:]]+/ /g' -e 's/[[:space:]]*$//' | sort -u; }
  cli "show ns runningConfig" > "$WORK/running.txt"
  if [ -s "$WORK/running.txt" ] && grep -q '^add \|^set \|^bind ' "$WORK/running.txt"; then
    norm_cfg < "$WORK/running.txt" > "$WORK/run.cfg"; norm_cfg < "$NSCONF" > "$WORK/saved.cfg"
    UD=$(diff "$WORK/saved.cfg" "$WORK/run.cfg" | grep -E '^[<>]'); NUD=$(echo "$UD" | grep -c .)
    if [ "$NUD" -gt 0 ]; then
      UNSAVED=1
      echo "$UD" | svc_split "$WORK/ud_svc.txt" "$WORK/ud_pol.txt" "$WORK/ud_rest.txt"   # 18.25: Zeilen zu Service-Konten loesen kein Rot aus, bleiben aber Gelb und sichtbar
      if grep -qE '^> (add|bind) system (user|group)|^> (set|add) authentication|^< bind (authentication|vpn) vserver|^> add (responder|vpn traffic)' "$WORK/ud_rest.txt"; then
        flag_red "$(msg CHECK_UNSAVED_RED "$NUD")"; COMPROMISE=1
      else flag_yel "$(msg CHECK_UNSAVED_YEL "$NUD")"; fi
      echo "$UD" | awk -v r="$(msg CHECK_DIFF_SAVED_ONLY)" -v a="$(msg CHECK_DIFF_RUNNING_ONLY)" '/^< / { print r " " substr($0,3); next } /^> / { print a " " substr($0,3); next } { print }' | show 8 1
    else grn "$(msg CHECK_UNSAVED_NONE_OK)"; fi
  else   # 18.28: als WARN mit der Meldung der Appliance; als INFO ging unter, dass der Vergleich gar nicht stattfand
    _re=$(grep -a . "$WORK/running.txt" | head -1 | tr -c '\11\12\40-\176' '.' | cut -c1-160)
    out "$(tagf TAG_WARN)$(msg CHECK_RUNNING_WARN "${_re:-$(msg CHECK_RUNNING_NOOUT_FRAG)}")" 1; fi
  AS=$(cli "show aaa session" | grep -aciE 'client ip|user')
  [ "${AS:-0}" -gt 0 ] && inf "$(msg CHECK_AAA_SESSIONS "$AS")" 1 && cli "show aaa session" | sed -E 's/([Ss]ession[[:space:]]*[Kk]ey[[:space:]]*[:=][[:space:]]*)[^[:space:]]+/\1***/' | show 10
fi
# Simple ACLs (18.25): Regeln statt Zeilen gezaehlt (gelesen vor dem Sperr-Befund in Block 4); eine gescheiterte Abfrage steht als WARN da
if [ -n "$SACL_ERR" ]; then out "$(tagf TAG_WARN)$(msg CHECK_SIMPLEACL_WARN "$SACL_ERR")" 1
elif [ "$SACL_OK" -eq 1 ] && [ "$SACL_N" -gt 0 ]; then
  inf "$(msg CHECK_SIMPLEACL "$SACL_N" "$SACL_TTL" "$( [ -n "${QUICKCHECK_BLOCK_ACL_PREFIX:-}" ] && msg CHECK_SIMPLEACL_QCB_FRAG "$SACL_QCB" "$QUICKCHECK_BLOCK_ACL_PREFIX")")" 1
fi
# --compare: neue oder geaenderte Web-Dateien, neue User und Listener gegenueber einem Snapshot
if [ -n "$COMPARE" ]; then
  CDIR=""
  if [ "$COMPARE" = latest ] || [ "$COMPARE" = cron ]; then
    if [ "$COMPARE" = cron ]; then
      LAST=""; for ix in $(ls -t "$BASE_DIR"/out/*_index.txt 2>/dev/null); do
        if grep -q '^status=complete$' "$ix"; then LAST="${ix%_index.txt}_1-config.tgz"; [ -f "$LAST" ] && break; LAST=""; fi
      done
    else LAST=$(ls -t "$BASE_DIR"/out/*_1-config.tgz 2>/dev/null | head -1); fi
    if [ -n "$LAST" ]; then
      NEED=$(( $(wc -c < "$LAST" | tr -d ' ') / 1024 * 4 + 20480 )); FREE=$(free_kb "$WORK")
      if [ -n "$FREE" ] && [ "$FREE" -lt "$NEED" ]; then
        inf "$(msg CHECK_CMP_NO_SPACE "$COMPARE" "$WORK" "${FREE}" "${NEED}" "$(basename "$LAST")")" 1
      else
        mkdir -p "$WORK/cmp" && tar -xzf "$LAST" -C "$WORK/cmp" manifest state 2>"$WORK/tar.err" && CDIR="$WORK/cmp"
        [ -n "$CDIR" ] || { _te=$(head -1 "$WORK/tar.err" 2>/dev/null); inf "$(msg CHECK_CMP_EXTRACT_FAIL "$COMPARE" "$(basename "$LAST")" "$_te")" 1; }
      fi
    else inf "$(msg CHECK_CMP_NO_SET "$COMPARE" "$BASE_DIR")" 1; fi
  else CDIR="${COMPARE%/}"; fi
  if [ -n "$CDIR" ] && [ -f "$CDIR/manifest/files.tsv" ]; then
    CTS=$(awk -F'\t' '$1=="snapshot_ts"{print $2}' "$CDIR/manifest/meta.tsv" 2>/dev/null)
    inf "$(msg CHECK_CMP_AGAINST "${CTS:-$(msg CHECK_UNKNOWN)}" "$COMPARE")" 1
    if [ "$MODE" = online ] && [ -n "$WD" ]; then
      # aktuelle Web-Dateien mit mtime und Groesse gegen das alte Manifest
      find $WD -type f 2>/dev/null | perl -ne 'chomp; @s=stat($_); print "$_\t$s[9]\t$s[7]\n" if @s' | sort > "$WORK/cur.tsv"
      awk -F'\t' 'NR>1 && $2=="f" {print $1"\t"$7"\t"$3}' "$CDIR/manifest/files.tsv" | sort > "$WORK/old.tsv"
      join -t "$(printf '\t')" -a 1 -o 1.1,1.2,1.3,2.2,2.3 "$WORK/cur.tsv" "$WORK/old.tsv" 2>/dev/null \
           | awk -F'\t' '$4=="" {print "NEU\t"$1} $4!="" && ($2!=$4 || $3!=$5) {print "GEAENDERT\t"$1}' > "$WORK/ch_all.tsv"
      # Whitelist auf den reinen Pfad anwenden (verankerte Regeln ^/ und ...$ muessen passen), dann Status wieder dazu
      cut -f2 "$WORK/ch_all.tsv" | filter_wl "$WL_WEBFILE" > "$WORK/ch_keep.txt"
      CH=$(awk -F'\t' 'NR==FNR { k[$0]=1; next } ($2 in k)' "$WORK/ch_keep.txt" "$WORK/ch_all.tsv")
      NCH=$(echo "$CH" | grep -c .)
      if [ "$NCH" -gt 0 ]; then
        if [ "$NCH" -ge 20 ]; then flag_yel "$(msg CHECK_CMP_WEB_MANY_YEL "$NCH" "${CTS:-?}")"
        else flag_yel "$(msg CHECK_CMP_WEB_YEL "$NCH" "${CTS:-?}")"; fi
        echo "$CH" | awk -F'\t' -v n="$(msg CHECK_CMP_NEW)" -v c="$(msg CHECK_CMP_CHANGED)" '{ print ($1=="NEU" ? n : c) "\t" $2 }' | show 10 1
      else grn "$(msg CHECK_CMP_WEB_NONE_OK "${CTS:-?}")"; fi
    fi
    OU=$(grep -E '^add system user ' "$CDIR/state/system_users.txt" 2>/dev/null | awk '{print $4}' | tr -d '"' | sort -u)
    CU=$(grep -E '^add system user ' "$NSCONF" | awk '{print $4}' | tr -d '"' | sort -u)
    NU=$(for u in $CU; do echo "$OU" | grep -qx "$u" || echo "$u"; done)
    [ -n "$NU" ] && { flag_red "$(msg CHECK_CMP_NEW_USER_RED "${CTS:-?}" "$(echo $NU)")"; COMPROMISE=1; }
    if [ "$MODE" = online ] && [ -f "$CDIR/state/sockstat_4l.txt" ]; then
      sockstat -4l 2>/dev/null | awk 'NR>1{print $2" "$6}' | sort -u > "$WORK/lsnow.txt"
      awk 'NR>1{print $2" "$6}' "$CDIR/state/sockstat_4l.txt" | sort -u > "$WORK/lsold.txt"
      NL=$(while read -r l; do grep -qxF "$l" "$WORK/lsold.txt" || echo "$l"; done < "$WORK/lsnow.txt" | filter_wl "$WL_LISTENER")
      [ -n "$NL" ] && { flag_yel "$(msg CHECK_CMP_NEW_LISTENER_YEL "${CTS:-?}")"; echo "$NL" | show 5 1; }
    fi
  elif [ -n "$CDIR" ]; then inf "$(msg CHECK_CMP_NO_MANIFEST "$CDIR")" 1; fi
fi
[ "$COMPROMISE" -eq 0 ] && grn "$(msg CHECK_NO_HITS_OK)"

# =============================================================================
hdr "$(msg HDR_BLOCK6)"
# =============================================================================
prof_mark block5; [ "${QC_PROFILE:-0}" = 1 ] && inf "$(msg PROFILE_INFO "$PROF_LINE")" 1
# Vergleich mit dem letzten Lauf (18.1): juengstes JSON dieses Hosts im Reportverzeichnis; Rot-/Gelb-Codes neu und weggefallen
NEW_N=0; GONE_N=0
if [ "$NO_OUT" -eq 0 ] && [ -d "$(dirname "$OUTFILE")" ]; then
  # 18.25: nur gegen den letzten Lauf mit gleichem Fenster (Feld window im JSON); ein anderes Fenster zeigt andere Befunde, ohne dass
  # sich etwas geaendert hat. JSON ohne das Feld zaehlen nicht, anon-Fassungen auch nicht (der Ersatzname kann dem Hostnamen gleichen).
  # Gepackte Laeufe (REPORT_ARCHIVE) werden nicht gelesen.
  PREV_JSON=""; _pany=0
  for _pj in $(ls -t "$(dirname "$OUTFILE")"/ns_quickcheck_"$HOST"_*.json 2>/dev/null | grep -v "^$JSONFILE$" | grep -v '_anon\.json$' | head -200); do
    _pany=1; grep -q "\"window\": \"${HOURS}h\"" "$_pj" 2>/dev/null && { PREV_JSON="$_pj"; break; }
  done
  [ -z "$PREV_JSON" ] && [ "$_pany" -eq 1 ] && inf "$(msg CMP_PREV_NO_WINDOW_INFO "$HOURS")" 1
  if [ -n "$PREV_JSON" ]; then
    perl -ne 'if (/^\s*"(red|yellow)": \[(.*)$/) { my ($lv,$b)=($1,$2); while ($b =~ /\{"code": "([A-Z0-9_]*)", "text": "((?:[^"\\]|\\.)*)"/g) { print "$lv\t$1\t$2\n" } }' "$PREV_JSON" 2>/dev/null | grep -v '^[a-z]*		' | sort -u > "$WORK/prev_codes.tsv"
    awk -F'\t' '$1=="R" { print "red\t" $2 } $1=="Y" { print "yellow\t" $2 }' "$JFIND" | grep -v '	$' | sort -u > "$WORK/cur_codes.tsv"
    # 18.14: alte CVE-Codes des Vorlaufs ueber CVE_ALIAS auf die gueltige ID heben (sonst "weg" und "neu" bei einer Umbenennung)
    printf '%s\n' "${CVE_ALIAS:-}" | awk -F'::' 'NF>=2 { o=$1; n=$2; gsub(/-/,"_",o); gsub(/-/,"_",n); print "BUILD_VULN_" o "\tBUILD_VULN_" n }' > "$WORK/cve_alias_codes.tsv"
    awk -F'\t' -v a="$WORK/cve_alias_codes.tsv" 'FILENAME==a { m[$1]=$2; next } { c=$2; if (c in m) c=m[c]; print $1 "\t" c }' "$WORK/cve_alias_codes.tsv" "$WORK/prev_codes.tsv" | sort -u > "$WORK/prev_k.txt"
    # FILENAME statt NR==FNR: eine leere erste Datei wuerde sonst die zweite als erste lesen
    awk -v a="$WORK/prev_k.txt" 'FILENAME==a { k[$0]=1; next } !($0 in k)' "$WORK/prev_k.txt" "$WORK/cur_codes.tsv" > "$WORK/new_codes.txt"
    awk -v a="$WORK/cur_codes.tsv" 'FILENAME==a { k[$0]=1; next } !($0 in k)' "$WORK/cur_codes.tsv" "$WORK/prev_k.txt" > "$WORK/gone_codes.txt"
    NEW_N=$(grep -c . "$WORK/new_codes.txt"); GONE_N=$(grep -c . "$WORK/gone_codes.txt")
    _pts=$(basename "$PREV_JSON" | grep -oE '[0-9]{8}_[0-9]{6}' | head -1)
    if [ "$NEW_N" -gt 0 ] || [ "$GONE_N" -gt 0 ]; then inf "$(msg CMP_PREV_INFO "$_pts" "$NEW_N" "$GONE_N")" 1
      [ "$NEW_N" -gt 0 ] && out "          | $(msg CMP_PREV_NEW_DET "$(awk -F'\t' '{ printf "%s(%s) ", $2, $1 }' "$WORK/new_codes.txt")")" 1
      if [ "$GONE_N" -gt 0 ]; then out "          | $(msg CMP_PREV_GONE_DET)" 1   # 18.28: Ueberschrift vor den Zeilen, sie standen sonst unter "Neu"
        awk -F'\t' -v a="$WORK/gone_codes.txt" 'FILENAME==a { g[$0]=1; next } (($1 "\t" $2) in g) && !(($1 "\t" $2) in done) { done[$1 "\t" $2]=1; print $2 "\t" $1 "\t" $3 }' "$WORK/gone_codes.txt" "$WORK/prev_codes.tsv" \
        | awk -F'\t' -v m="$(msg_raw CMP_PREV_GONE_ROW)" 'function f(t,a,b,c) { gsub(/%1/,a,t); gsub(/%2/,b,t); gsub(/%3/,c,t); return t } NR<=10 { print f(m, $1, $2, $3) }' | while IFS= read -r _gl; do out "          | $_gl" 1; done
        fi
    else inf "$(msg CMP_PREV_SAME_INFO "$_pts")" 1; fi
  fi
fi
HAPEER=$(cg '^add HA node ' | awk '{print $5}' | head -1)
if [ "$COMPROMISE" -eq 1 ]; then
  ACTION=FORENSICS_FIRST; RC=2; out "$(msg TAG_ACTION): FORENSICS_FIRST" 1 R
  out "$(msg VERDICT_FORENSICS_HEAD)" 1
  out "$(msg VERDICT_FORENSICS_STEP1)" 1
  out "$(msg VERDICT_FORENSICS_STEP2)" 1
  out "$(msg VERDICT_FORENSICS_STEP3)" 1
elif [ "$VULN" -eq 1 ] || [ "$VULN9" -eq 1 ]; then
  ACTION=UPDATE; RC=2; out "$(msg TAG_ACTION): UPDATE" 1 R
  if [ "$VULN" -eq 1 ]; then
    _ocve=$(grep '^OPEN' "$WORK/cve.txt" 2>/dev/null | awk '{print $2}' | sort -u | tr '\n' ',' | sed 's/,$//; s/,/, /g'); _octx=$(grep '^OPEN' "$WORK/cve.txt" 2>/dev/null | awk '{print $3}' | sort -u | tr '\n' ',' | sed 's/,$//; s/,/, /g')
    _oexp=""; grep '^OPEN' "$WORK/cve.txt" 2>/dev/null | grep -qE 'CVE-2026-(88771|88772|109618|109619) ' && _oexp="$(msg VERDICT_EXPLOITED_FRAG)"
    if [ "$EOL" -eq 1 ]; then out "$(msg VERDICT_UPDATE_EOL "$REL")" 1
    elif [ -n "$_ocve" ]; then out "$(msg VERDICT_UPDATE_VULN "$BUILD" "$_ocve" "$_octx" "$_oexp" "$TRAIN" "${TARGET_BUILD:-${FIXMAX:-?}}")" 1
    else out "$(msg VERDICT_UPDATE_INCOMPLETE "$BUILD")" 1; fi
  fi
  [ "$VULN9" -eq 1 ] && out "$(msg VERDICT_UPDATE_SAML "$(grep '^SAMLOPEN' "$WORK/cve.txt" | awk '{print $2}' | sort -u | tr '\n' ' ')" "$TRAIN" "${TARGET_BUILD:-${FIXMAX:-?}}")" 1
  [ "$TRACES" -eq 1 ] && out "$(msg VERDICT_UPDATE_TRACES)" 1
  [ "$TRACES" -eq 0 ] && out "$(msg VERDICT_UPDATE_NO_TRACES)" 1
  [ "$ISN_OPEN" -eq 1 ] && out "$(msg VERDICT_UPDATE_ISN)" 1
  out "$(msg VERDICT_UPDATE_HA)" 1
elif [ "$ISN_OPEN" -eq 1 ] || { [ "$TRACES" -eq 1 ] && [ "$MITIG_OK" -eq 0 ]; } || [ "$YEL_COUNT" -gt 0 ] || [ "$COVERAGE" = partial ] || [ "${BLOCK_LEAK:-0}" -eq 1 ]; then
  ACTION=INVESTIGATE; RC=1; out "$(msg TAG_ACTION): INVESTIGATE" 1 Y
  [ "$COVERAGE" = partial ] && out "$(msg VERDICT_INV_COVERAGE "${COVERAGE_WHY}")" 1
  out "$(msg VERDICT_INV_HEAD)" 1
  out "$(msg VERDICT_INV_REPEAT)" 1
  out "$(msg VERDICT_INV_OPEN_POINTS)" 1
  [ "$ISN_OPEN" -eq 1 ] && out "$(msg VERDICT_INV_ISN)" 1
  [ "$TRACES" -eq 1 ] && out "$(msg VERDICT_INV_TRACES)" 1
  [ "$UNSAVED" -eq 1 ] && out "$(msg VERDICT_INV_UNSAVED)" 1
  out "$(msg VERDICT_INV_IOC_SCAN)" 1
else
  ACTION=OK; RC=0; out "$(msg TAG_ACTION): OK" 1 G
  if [ "$ORG_COUNT" -gt 0 ]; then out "$(msg VERDICT_OK_COVERED "$ORG_COUNT")" 1
  else out "$(msg VERDICT_OK)" 1; fi
fi
[ "$SAVE_MISSING" -eq 1 ] && out "$(msg VERDICT_SAVE_MISSING_NOTE "$CONFBUILD")" 1
[ "${BLOCK_LEAK:-0}" -eq 1 ] && out "$(msg VERDICT_BLOCK_LEAK_NOTE)" 1
[ -n "$HAPEER" ] && out "$(msg VERDICT_HA_PEER "$HAPEER" "$SELFDIR" "$(basename "$SELF")" "$HOURS")" 1
out "" 1
BLOCKED_SEEN=$(awk -F'\t' '$5 != "" { print $2 }' "$JIPS" 2>/dev/null | sort -u | grep -c .)
# Adressen dieses Laufs mit Status gegenueber dem Bestand (kumulierte Liste, Stand vor diesem Lauf) und Sperrliste
if [ -s "$JIPS" ]; then
  _cumf="$(dirname "${OUTFILE:-.}")/ns_quickcheck_observed_ips.tsv"; [ "$NO_OUT" -eq 1 ] && _cumf=""
  out "$(msg ADDR_RUN_LIST_HEAD)" 1
  sort "$JIPS" | awk -F'\t' '{ k=$1 FS $2; n[k]+=$3; bl[k]=$5 } END { for (k in n) printf "%s\t%d\t%s\n", k, n[k], bl[k] }' | sort -t"$(printf '\t')" -k2,2 -k1,1 \
  | while IFS="$(printf '\t')" read -r _cat _ip _n _bl; do
      _st="$(msg ADDR_STATUS_NEW)"; if [ -n "$_cumf" ] && [ -f "$_cumf" ]; then _row=$(grep -v '^#' "$_cumf" | awk -F'\t' -v c="$_cat" -v i="$_ip" '$1==c && $2==i { if (NF>=11) print $8 "\t" $7 "\t" $9; else print $5 "\t" $4 "\t" $6; exit }')
        if [ -n "$_row" ]; then _f=$(echo "$_row" | cut -f1 | cut -c1-10); _d=$(echo "$_row" | cut -f2); _l=$(echo "$_row" | cut -f3 | cut -c1-10); [ "$_l" != "$(date +%Y-%m-%d)" ] && _d=$((_d + 1)); _st="$(msg ADDR_STATUS_KNOWN "$_f" "$_d")"; fi; fi
      _bs="$(msg ADDR_BLOCKED_NO)"; [ -n "$_bl" ] && { _sd=$(echo "$_bl" | cut -d'|' -f2); _bs="$(msg ADDR_BLOCKED_SINCE "${_sd:-$(msg CHECK_UNKNOWN)}")"; }
      _te=$(trusted_expired_info "$_ip"); [ -n "$_te" ] && _bs="$_bs$(msg TRUST_EXPIRED_LIST_FRAG "$_te")"
      case "$_cat" in trusted_*) _ti=$(trusted_info "$_ip"); _tt=${_ti#*|}; _tm=${_ti%%|*}; if [ -n "$_tt" ]; then _bs="trusted$(msg TRUST_UNTIL_FRAG "$_tt")"; else _bs="trusted$(msg TRUST_UNLIMITED_FRAG)"; fi; [ -n "$_tm" ] && _bs="$_bs$(msg TRUST_NOTE_FRAG "$_tm")" ;; esac
      out "  $(printf '%-18s %-22s %-32s %s' "$_ip" "$_cat" "$_st" "$_bs")" 1
    done
  _tot=$(sort "$JIPS" | cut -f1,2 | sort -u | grep -c .); out "$(msg ADDR_RUN_LIST_TOTAL "$_tot")" 1
  out "" 1
fi
VULN_OPEN=$(grep -c "^OPEN" "$WORK/cve.txt" 2>/dev/null); VULN_OPEN=${VULN_OPEN:-0}
RESULT="RESULT host=$HOST version=$VERSION build=${BUILD:-?} mode=$MODE cli=$CLI_MODE window=${HOURS}h saml=$SAML vuln96=$VULN96 vuln_open=$VULN_OPEN vuln63=$VULN63 vuln79=$VULN9 isn_open=$ISN_OPEN traces=$TRACES mitigation=$MITIG_OK unsaved=$UNSAVED save_missing=$SAVE_MISSING compromise=$COMPROMISE red=$RED_COUNT yellow=$YEL_COUNT orange=$ORG_COUNT blocked_seen=${BLOCKED_SEEN:-0} block_list=${QCB_STATE:-off} trusted_seen=$TRUST_COUNT shell_sessions=${SHELL_N:-0} shell_suspect=${SHELL_SUSPECT:-0} crashes=${NCRASH:-0} new=${NEW_N:-0} gone=${GONE_N:-0} lang=$MSG_LANG coverage=$COVERAGE action=$ACTION rules=$RULES_VERSION script_sha256=${SCRIPT_SHA:-?} rules_sha256=${RULES_SHA:-?} msg_sha256=${MSG_SHA256:-?} custom=${CUSTOM_VERSION:-none} custom_sha256=${CUSTOM_SHA:-none} cve_custom=${CVE_CUSTOM_N:-0} cve_conflict=${CVE_CONFLICT_N:-0} runtime=$(( $(date +%s) - NOW ))s"
[ "${FOOTER:-1}" -eq 1 ] && { out "" 1; out "$(msg FOOT_CREATED "$VERSION" "$RULES_VERSION")" 1; }
out "$RESULT" 1

# --- JSON ----------------------------------------------------------------------
if [ "$NO_OUT" -eq 0 ]; then
  IPSFILE="${OUTFILE%.txt}_ips.tsv"
  # Kontendateien (18.1): <report>_accounts.tsv (eine Zeile je Konto mit Fehlversuchen, Lage A-G der Adresse),
  # <report>_logons.tsv (Zeitachse je Ereignis), ns_quickcheck_observed_accounts.tsv (kumuliert je Konto ueber alle Laeufe,
  # nur Ereignisse nach dem letzten gezaehlten Zeitpunkt, damit ueberlappende Fenster nicht doppelt zaehlen)
  if [ -s "$WORK/aaa.tsv" ]; then ACCFILE="${OUTFILE%.txt}_accounts.tsv"; LOGONFILE="${OUTFILE%.txt}_logons.tsv"
    ACCCUM="$(dirname "$OUTFILE")/ns_quickcheck_observed_accounts.tsv"
    awk -F'\t' -v OFS='\t' -v a="$WORK/aaa_ip.txt" 'FILENAME==a { if ($8!="") { n=split($9, uu, ","); for (i=1;i<=n;i++) lage[uu[i] SUBSEP $1]=$14 } next }
      $4=="" { next }
      { k=$4; if ($2=="fail") { f[k]++; if (!(k in ff)) ff[k]=$1; lf[k]=$1; if (!((k SUBSEP $3) in a2)) { a2[k SUBSEP $3]=1; na[k]++ } if ((k SUBSEP $3) in lage) L[k]=lage[k SUBSEP $3] }
        else if ($2=="ok") { o[k]++; if ((k in lf) && $1>=lf[k] && !(k in fo)) fo[k]=$1 }
        if ($1 > mx[k]) mx[k]=$1 }
      END { for (k in f) print k, f[k], o[k]+0, na[k]+0, ff[k], lf[k], (k in fo ? fo[k] : "-"), (L[k]=="" ? "-" : L[k]), mx[k] }' "$WORK/aaa_ip.txt" "$WORK/aaa.tsv" | sort > "$WORK/acc_raw.tsv"
    { echo "$(msg ACC_HEAD "$VERSION" "$HOST" "$TS")"; echo "konto	fehl	erfolg	adressen	erster_fehl	letzter_fehl	erfolg_nach_fehl	lage"
      perl -MPOSIX -ne 'chomp; my @f=split /\t/; sub d { my $t=shift; return "-" if $t eq "-" || $t eq ""; strftime("%Y-%m-%d %H:%M", localtime($t)) } print join("\t", $f[0], $f[1], $f[2], $f[3], d($f[4]), d($f[5]), d($f[6]), $f[7]), "\n"' "$WORK/acc_raw.tsv"
    } > "$ACCFILE"; chmod 600 "$ACCFILE" 2>/dev/null
    { echo "$(msg LOGON_HEAD "$VERSION" "$HOST" "$TS")"; echo "konto	konto_roh	zeit	adresse	ergebnis	detail"
      perl -MPOSIX -ne 'chomp; my @f=split /\t/; next if !defined $f[3] || $f[3] eq ""; my $r=$f[1]; $r=($f[5] =~ /failed/ ? "factor_fail" : "factor_ok") if $f[1] eq "factor"; print join("\t", $f[3], $f[4], strftime("%Y-%m-%d %H:%M", localtime($f[0])), $f[2], $r, $f[5]), "\n"' "$WORK/aaa.tsv" | sort -t"$(printf '\t')" -k1,1 -k3,3
    } > "$LOGONFILE"; chmod 600 "$LOGONFILE" 2>/dev/null
    # kumuliert: Bestand (konto zuerst zuletzt tage fehl erfolg adressen_max lage last_epoch) + neue Ereignisse nach last_epoch
    { grep -v '^#' "$ACCCUM" 2>/dev/null | grep -v '^konto	' | awk -F'\t' -v OFS='\t' '{ print "B", $0 }'
      perl -MPOSIX -ne 'chomp; my @f=split /\t/; next if !defined $f[3] || $f[3] eq ""; print "E\t$f[3]\t$f[0]\t$f[1]\t$f[2]\t".strftime("%Y-%m-%d", localtime($f[0]))."\n"' "$WORK/aaa.tsv"
      awk -F'\t' -v OFS='\t' '{ print "L", $1, $8, $4 }' "$WORK/acc_raw.tsv"; } \
    | awk -F'\t' -v OFS='\t' '
        $1=="B" { k=$2; zu[k]=$3; zl[k]=$4; tg[k]=$5; fe[k]=$6; ok[k]=$7; am[k]=$8; lg[k]=$9; le[k]=$10+0; days[k SUBSEP $4]=1; next }
        $1=="L" { lgn[$2]=$3; an[$2]=$4; next }
        $1=="E" { k=$2; t=$3+0; if (t <= le[k]+0) next; d=$6
                  if (!(k in zu)) { zu[k]=d; tg[k]=0; fe[k]=0; ok[k]=0; am[k]=0; lg[k]="-"; le[k]=0 }
                  if (!((k SUBSEP d) in days)) { days[k SUBSEP d]=1; tg[k]++ } if (d > zl[k] || zl[k]=="") zl[k]=d
                  if ($4=="fail") fe[k]++; else if ($4=="ok") ok[k]++; if (t > le[k]) le[k]=t; next }
        END { for (k in zu) { if ((k in lgn) && lgn[k]!="-") lg[k]=lgn[k]; if (an[k]+0 > am[k]+0) am[k]=an[k]; print k, zu[k], zl[k], tg[k], fe[k], ok[k], am[k], lg[k], le[k] } }' \
    | sort > "$WORK/acc_cum.tsv"
    { echo "$(msg ACC_CUM_HEAD "$HOST" "$(date +'%Y-%m-%d %H:%M')")"; echo "konto	zuerst	zuletzt	tage	fehl_gesamt	erfolg_gesamt	adressen_max	letzte_lage	last_epoch"; cat "$WORK/acc_cum.tsv"; } > "$ACCCUM"; chmod 600 "$ACCCUM" 2>/dev/null
    # Gelb: Konto mit Fehlversuchen an >= ACC_DAYS_MIN Tagen ohne jeden Erfolg (kumuliert)
    _acq=$(awk -F'\t' -v m="${ACC_DAYS_MIN:-3}" '$4+0 >= m && $6+0 == 0 && $5+0 > 0 { printf "%s(%s Tage, %s) ", $1, $4, $5 }' "$WORK/acc_cum.tsv")
    if [ -n "$_acq" ]; then flag_yel "$(msg ACC_NEVER_OK_YEL "$(echo "$_acq" | wc -w | tr -d ' ')" "${ACC_DAYS_MIN:-3}")"; out "          | $(msg ACC_NEVER_OK_DET "$_acq")" 1; fi
  fi
  prof_mark accounts
  { echo "$(msg ADDR_IPS_HEAD1)"
    echo "$(msg ADDR_IPS_HEAD2)"
    echo "$(msg ADDR_IPS_HEAD3)"
    echo "$(msg ADDR_IPS_HEAD4)"
    # grund: staerkster Grund je Kategorie und Adresse (Rangfolge in rk); konto_adressen und konten_norm: hoechster Wert
    sort "$JIPS" | awk -F'\t' 'function rk(g) { return g=="machine_rate" ? 7 : g=="machine_accounts" ? 6 : g=="machine_net" ? 5 : g=="sleeper" ? 4 : g=="bf_account" ? 3 : g=="injection_access" ? 2 : g=="injection_line" ? 1 : 0 }
      { k=$1 FS $2; n[k]+=$3; src[k]=$4; bl[k]=$5; if ($6!="" && $6+0 >= ka[k]+0) ka[k]=$6; if ($7!="" && $7+0 >= ko[k]+0) ko[k]=$7; if ($8!="" && $8+0 >= kn[k]+0) kn[k]=$8
        if ($9!="" && rk($9) > rk(gr[k])) gr[k]=$9; if ($10!="" && $10+0 >= kad[k]+0) kad[k]=$10; if ($11!="" && $11+0 >= knm[k]+0) knm[k]=$11 }
      END { for (k in n) printf "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k, n[k], src[k], bl[k], ka[k], ko[k], kn[k], gr[k], kad[k], knm[k] }' | sort
  } > "$IPSFILE"; chmod 600 "$IPSFILE" 2>/dev/null
  NIPS=$(grep -cv '^#' "$IPSFILE")
  # kumulierte Liste je Appliance: Bestand plus Lauf, Schluessel Kategorie plus Adresse
  CUM="$(dirname "$OUTFILE")/ns_quickcheck_observed_ips.tsv"; TSH=$(date +'%Y-%m-%d %H:%M'); NEWIPS=0
  if [ "$NIPS" -gt 0 ] || [ -f "$CUM" ]; then
    { grep -v '^#' "$CUM" 2>/dev/null | awk '{ printf "B\t%s\n", $0 }'; grep -v '^#' "$IPSFILE" | awk '{ printf "L\t%s\n", $0 }'; } \
      | awk -F'\t' -v ts="$TSH" -v hrs="$HOURS" 'function rk(g) { return g=="machine_rate" ? 7 : g=="machine_accounts" ? 6 : g=="machine_net" ? 5 : g=="sleeper" ? 4 : g=="bf_account" ? 3 : g=="injection_access" ? 2 : g=="injection_line" ? 1 : 0 }
        # Bestand: neues Format 11 Spalten (NF==11); altes Format 8 Spalten (anzahl_gesamt, laeufe/tage) wird uebernommen: Summe als max, Fenster unbekannt (0)
        $1=="B" && NF>=12 { k=$2 FS $3; n[k]=$4; nw[k]=$5; mxn[k]=$6; mxw[k]=$7; r[k]=$8; f[k]=$9; l[k]=$10; o[k]=$11; b[k]=$12; if (NF>=14) { km[k]=$13; kom[k]=$14 } if (NF>=17) { gr[k]=$15; kad[k]=$16; knm[k]=$17 } next }
        $1=="B" { k=$2 FS $3; n[k]=$4; nw[k]=0; mxn[k]=$4; mxw[k]=0; r[k]=$5; f[k]=$6; l[k]=$7; o[k]=$8; b[k]=$9; next }
        $1=="L" { k=$2 FS $3; if (k in n) { n[k]=$4; nw[k]=hrs; if ($4+0 > mxn[k]+0) { mxn[k]=$4; mxw[k]=hrs } if (substr(l[k],1,10) != substr(ts,1,10)) r[k]++; l[k]=ts } else { n[k]=$4; nw[k]=hrs; mxn[k]=$4; mxw[k]=hrs; r[k]=1; f[k]=ts; l[k]=ts; o[k]=$5; new++ } b[k]=$6
                   if ($7!="" && (km[k]=="" || $7+0 > km[k]+0)) km[k]=$7; if ($8!="" && (kom[k]=="" || $8+0 > kom[k]+0)) kom[k]=$8
                   if ($10!="" && rk($10) > rk(gr[k])) gr[k]=$10; if ($11!="" && (kad[k]=="" || $11+0 > kad[k]+0)) kad[k]=$11; if ($12!="" && (knm[k]=="" || $12+0 > knm[k]+0)) knm[k]=$12 }
        END { for (k in n) printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k, n[k], nw[k], mxn[k], mxw[k], r[k], f[k], l[k], o[k], b[k], km[k], kom[k], gr[k], kad[k], knm[k]; printf "%d\n", new+0 > "/dev/stderr" }' 2>"$WORK/cum.new" | sort > "$WORK/cum.tsv"
    NEWIPS=$(cat "$WORK/cum.new"); CUMN=$(grep -c . "$WORK/cum.tsv"); SINCE=$(head -1 "$CUM" 2>/dev/null | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}' | head -1); [ -n "$SINCE" ] || SINCE="$TSH"
    { echo "$(msg ADDR_CUM_HEAD1 "$HOST" "$SINCE" "$CUMN" "$TSH")"
      echo "$(msg ADDR_CUM_HEAD2)"
      echo "$(msg ADDR_CUM_HEAD3)"
      echo "$(msg ADDR_CUM_HEAD4)"
      echo "$(msg ADDR_CUM_HEAD5)"
      echo "$(msg ADDR_CUM_HEAD6)"
      echo "$(msg ADDR_CUM_HEAD7)"
      cat "$WORK/cum.tsv"; } > "$CUM"; chmod 600 "$CUM" 2>/dev/null
  fi
  [ -f "$WORK/hits.tsv" ] || : > "$WORK/hits.tsv"
  CVEALIAS="${CVE_ALIAS:-}" RESULT="$RESULT" HOST="$HOST" TS="$TS" JRED="$JRED" JYEL="$JYEL" JFIND="$JFIND" IPSFILE="$IPSFILE" VER="$VERSION" HITS="$WORK/hits.tsv" PROFJ="$PROF_JSON" perl -e '
    sub j { my $s=shift; $s =~ s/\\/\\\\/g; $s =~ s/"/\\"/g; $s =~ s/[\x00-\x1f]/ /g; return "\"$s\"" }
    sub lst { my $f=shift; open(my $h,"<",$f) or return "[]"; my @a=map { chomp; j($_) } <$h>; close $h; return "[".join(",",@a)."]" }
    my %kv = map { /^([^=]+)=(.*)$/ ? ($1,$2) : () } split / /, $ENV{RESULT};
    delete $kv{RESULT};
    print "{\n  \"script\": \"ns_quickcheck\", \"version\": ".j($ENV{VER}).", \"host\": ".j($ENV{HOST}).", \"ts\": ".j($ENV{TS}).",\n";
    print "  \"result\": {".join(", ", map { j($_).": ".j($kv{$_}) } sort keys %kv)."},\n";
    my $hits = "{}";
    if (open(my $hh,"<",$ENV{HITS})) { my @p; while (<$hh>) { chomp; my ($n,$v)=split /\t/; push @p, j($n).": ".j($v) if defined $v } close $hh; $hits="{".join(",",@p)."}" }
    print "  \"mitigation_hits\": $hits,\n";
    my @ips; if (open(my $ih,"<",$ENV{IPSFILE})) { while (<$ih>) { chomp; next if /^#/; my ($k,$ip,$n,$src,$bl,$ka,$ko,$kn,$gr,$kad,$knm)=split /\t/; push @ips, "{\"category\": ".j($k).", \"ip\": ".j($ip).", \"count\": ".($n+0).", \"observed_in\": ".j($src).", \"blocked\": ".j(defined $bl ? $bl : "").(defined $ka && $ka ne "" ? ", \"accounts\": ".($ka+0).", \"accounts_ok\": ".($ko+0).", \"fails_no_account\": ".($kn+0) : "").(defined $gr && $gr ne "" ? ", \"reason\": ".j($gr) : "").(defined $kad && $kad ne "" ? ", \"account_addresses\": ".($kad+0) : "").(defined $knm && $knm ne "" ? ", \"accounts_norm\": ".($knm+0) : "")."}" if defined $ip } close $ih }
    print "  \"observed_ips\": [".join(",",@ips)."],\n";
    my (@red,@yel,@org,@tru,$cur);
    if (open(my $fh,"<",$ENV{JFIND})) { while (<$fh>) { chomp; my ($k,$t)=split /\t/,$_,2; next unless defined $t; my $c="";
        if ($k =~ /^[RYOT]$/) { ($c,$t)=split /\t/,$t,2; ($c,$t)=("",$c) unless defined $t }
        if ($k eq "R") { $cur={code=>$c,text=>$t,d=>[]}; push @red,$cur } elsif ($k eq "Y") { $cur={code=>$c,text=>$t,d=>[]}; push @yel,$cur } elsif ($k eq "O") { $cur={code=>$c,text=>$t,d=>[]}; push @org,$cur } elsif ($k eq "T") { $cur={code=>$c,text=>$t,d=>[]}; push @tru,$cur } elsif ($k eq "D" && $cur) { push @{$cur->{d}},$t } } close $fh }
    my %al; for my $ln (split /\n/, ($ENV{CVEALIAS} // "")) { my @f=split /::/, $ln; next unless @f>=2; (my $o=$f[0]) =~ s/-/_/g; (my $n=$f[1]) =~ s/-/_/g; push @{$al{"BUILD_VULN_$n"}}, $f[0] }
    sub fl { my @a=@_; return "[".join(",", map { "{\"code\": ".j($_->{code}).", \"text\": ".j($_->{text}).", \"details\": [".join(",", map { j($_) } @{$_->{d}})."]".(exists $al{$_->{code}} ? ", \"aliases\": [".join(",", map { j($_) } @{$al{$_->{code}}})."]" : "")."}" } @a)."]" }
    print "  \"red\": ".fl(@red).",\n  \"yellow\": ".fl(@yel).",\n  \"orange\": ".fl(@org).",\n  \"trust\": ".fl(@tru).",\n  \"profile\": [".($ENV{PROFJ} =~ s/,$//r)."],\n  \"source_url\": \"https://ceterion.com/netscaler-quickcheck\"\n}\n";
  ' > "$JSONFILE" 2>/dev/null
  chmod 600 "$OUTFILE" "$JSONFILE" 2>/dev/null
  prof_mark iplist
  anon_map_build
  AHOST=$(awk -F'\t' -v h="$HOST" '$1=="host" && $2==h { print $3; exit }' "$ANON_MAP"); [ -n "$AHOST" ] || AHOST="gw-00"
  ANON_TXT="$(dirname "$OUTFILE")/ns_quickcheck_${AHOST}_${TS}_anon.txt"; ANON_JSON="${ANON_TXT%.txt}.json"
  _skipped=$(awk -F'\t' -v re="$ANON_RESERVED" '($1=="user" || $1=="mail") && (length($2) < 3 || tolower($2) ~ tolower(re)) { print $2 }' "$ANON_MAP" 2>/dev/null | tr '\n' ' ' | sed 's/ $//')
  { echo "$(msg HDR_ANON_REPORT_NOTE "$(wc -l < "$ANON_MAP" | tr -d ' ')" "$( [ -n "$_skipped" ] && echo "$(msg HDR_ANON_SKIPPED_FRAG "$_skipped")")")"; cat "$OUTFILE"; } > "$WORK/anon_in.txt"
  anon_apply "$WORK/anon_in.txt" "$ANON_TXT"
  anon_apply "$JSONFILE" "$ANON_JSON"
  # HTML-Report (18.22): aus dem fertigen Text-Report und aus dessen anon-Fassung; ein Fehlschlag aendert am Lauf nichts
  HTML_OUT=""; HTML_ANON=""
  if [ "${REPORT_HTML:-0}" = 1 ]; then
    if html_report "$OUTFILE" "${OUTFILE%.txt}.html"; then HTML_OUT="${OUTFILE%.txt}.html"; else rm -f "${OUTFILE%.txt}.html" 2>/dev/null; echo "$(msg ERR_HTML_FAILED "${OUTFILE%.txt}.html")" >&2; fi
    if html_report "$ANON_TXT" "${ANON_TXT%.txt}.html"; then HTML_ANON="${ANON_TXT%.txt}.html"; else rm -f "${ANON_TXT%.txt}.html" 2>/dev/null; fi
  fi
  # Adresslisten: anonymisierte Fassungen (Hostname, Bemerkungen der Sperr- und Vertrauensliste entfernt) und Share-Datei
  anon_list() { # infile outfile  (Spalten beobachtung und gesperrt bereinigen, dann Zuordnungstabelle)
    awk -F'\t' 'BEGIN { OFS="\t" } /^#/ { print; next }
      { for (i=1;i<=NF;i++) { if ($i ~ /\(trusted/) { sub(/: [^)]*\)/, ")", $i) }
          if ($i ~ /\|/ && $i !~ /^http/) { n=split($i, g, "|"); $i=(n>=2 ? g[2] : "") } } print }' "$1" > "$WORK/anon_list.tmp"
    anon_apply "$WORK/anon_list.tmp" "$2"; chmod 600 "$2" 2>/dev/null; }
  if [ -f "$IPSFILE" ]; then ANON_IPS="$(dirname "$OUTFILE")/ns_quickcheck_${AHOST}_${TS}_ips_anon.tsv"; anon_list "$IPSFILE" "$ANON_IPS"; fi
  if [ -f "${ACCFILE:-}" ] && [ "${ANON_ACCOUNTS:-0}" = 1 ]; then ANON_ACC="$(dirname "$OUTFILE")/ns_quickcheck_${AHOST}_${TS}_accounts_anon.tsv"; anon_apply "$ACCFILE" "$ANON_ACC"; chmod 600 "$ANON_ACC" 2>/dev/null
    ANON_LOGON="$(dirname "$OUTFILE")/ns_quickcheck_${AHOST}_${TS}_logons_anon.tsv"; anon_apply "$LOGONFILE" "$ANON_LOGON"; chmod 600 "$ANON_LOGON" 2>/dev/null
    ANON_ACCCUM="$(dirname "$OUTFILE")/ns_quickcheck_observed_accounts_anon.tsv"; anon_apply "$ACCCUM" "$ANON_ACCCUM"; chmod 600 "$ANON_ACCCUM" 2>/dev/null; fi
  prof_mark anon
  if [ -f "${CUM:-}" ]; then ANON_CUM="$(dirname "$OUTFILE")/ns_quickcheck_observed_ips_anon.tsv"; anon_list "$CUM" "$ANON_CUM"
    SHARE="$(dirname "$OUTFILE")/ns_quickcheck_${AHOST}_${TS}_share.tsv"
    { echo "$(msg SHARE_HEAD "$VERSION" "$(date +%Y-%m-%d)")"
      echo "# kategorie	ip	zuerst	zuletzt	tage	anzahl_max	max_fenster_h	anzahl_zuletzt	regeldatei"
      grep -v '^#' "$CUM" | awk -F'\t' -v re="${ATTACKER_IP_RE:-^$}" 'BEGIN { OFS="\t" }
        $1=="payload_download_host" || $1=="injection_source" || $1=="webshell_hit" || $1=="outbound_hit" || $1=="aaa_bruteforce" || $1=="aaa_maschine" || $1=="aaa_hit" || $1=="ssh_bruteforce" || ($1=="dropper_requester" && $5+0 >= 3) {
          rf = ($2 ~ re) ? "ja" : "nein"; print $1, $2, substr($8,1,10), substr($9,1,10), $7, $5, $6, $3, rf }' | sort -u; } > "$SHARE"; chmod 600 "$SHARE" 2>/dev/null
  fi
  [ "${NIPS:-0}" -gt 0 ] && echo "$(msg ADDR_RUN_SUMMARY "${OUTFILE%.txt}" "$NIPS" "${NEWIPS:-0}" "${BLOCKED_SEEN:-0}" "${SINCE:-$(msg ADDR_SINCE_TODAY)}" "${CUMN:-0}")"
  echo "$(msg FOOT_FILES "$OUTFILE" "$JSONFILE" "$ANON_TXT" "$ANON_JSON")"
  [ -n "${HTML_OUT:-}" ] && echo "$(msg FOOT_HTML "$HTML_OUT" "${HTML_ANON:-}")"
  if [ -f "${ACCFILE:-}" ]; then if [ "${ANON_ACCOUNTS:-0}" = 1 ]; then echo "$(msg FOOT_ACCOUNTS "$ACCFILE" "$(grep -vc '^#\|^konto	' "$ACCFILE")" "$LOGONFILE" "$ACCCUM" "$(grep -vc '^#\|^konto	' "$ACCCUM")")"
    else echo "$(msg FOOT_ACCOUNTS_NOANON "$ACCFILE" "$(grep -vc '^#\|^konto	' "$ACCFILE")" "$LOGONFILE" "$ACCCUM" "$(grep -vc '^#\|^konto	' "$ACCCUM")" "$0")"; fi; fi
  prof_total
  [ -n "${ANON_CUM:-}" ] && echo "$(msg SHARE_FILES "${ANON_IPS:-}" "$ANON_CUM" "${SHARE:-}")"
  # Tagesarchive (18.17): Reportdateien abgeschlossener Tage je Tag in ein tar.gz, erst pruefen, dann Originale loeschen.
  # Auswahl ueber den Zeitstempel im Dateinamen (ns_quickcheck_<host>_<JJJJMMTT>_<HHMMSS>...), nie ueber mtime; kumulierte
  # Listen, Sperre und Archive tragen kein solches Muster und bleiben. Tage bis zur Grenze (jetzt minus
  # REPORT_UNPACKED_HOURS) bleiben vollstaendig offen, also auch der juengste Lauf, den der naechste Vergleich liest.
  case "${REPORT_ARCHIVE:-}" in
    '') ;;
    day)
      _ad=$(dirname "$OUTFILE")
      case "${REPORT_UNPACKED_HOURS:-48}" in ''|*[!0-9]*) _uh=48 ;; *) _uh=$REPORT_UNPACKED_HOURS ;; esac
      _cutday=$(perl -e '@t=localtime($ARGV[0]-$ARGV[1]*3600); printf "%04d%02d%02d", $t[5]+1900, $t[4]+1, $t[3]' "$NOW" "$_uh")
      _d8='[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]'; _d6='[0-9][0-9][0-9][0-9][0-9][0-9]'
      ls "$_ad" 2>/dev/null | grep "^ns_quickcheck_.*_${_d8}_${_d6}[._]" > "$WORK/arch.all"
      sed "s/^ns_quickcheck_.*_\\(${_d8}\\)_${_d6}[._].*/\\1/" "$WORK/arch.all" | sort -u > "$WORK/arch.days"
      _an=0; _adays=0; _um=$(umask)
      while read -r _day; do
        [ "$_day" -lt "$_cutday" ] || continue
        : > "$WORK/arch.list"
        grep "^ns_quickcheck_.*_${_day}_${_d6}[._]" "$WORK/arch.all" > "$WORK/arch.cand"
        while read -r _f; do [ -f "$_ad/$_f" ] && [ ! -L "$_ad/$_f" ] && printf '%s\n' "$_f" >> "$WORK/arch.list"; done < "$WORK/arch.cand"
        _nf=$(grep -c . "$WORK/arch.list"); [ "$_nf" -gt 0 ] || continue
        _af="$_ad/ns_quickcheck_${HOST}_${_day}.tar.gz"; _i=2
        while [ -e "$_af" ]; do _af="$_ad/ns_quickcheck_${HOST}_${_day}_${_i}.tar.gz"; _i=$((_i + 1)); done
        _tmp="$_ad/.ns_quickcheck_archive.$$"
        umask 077; tar -czf "$_tmp" -C "$_ad" -T "$WORK/arch.list" 2> "$WORK/arch.err"; _trc=$?; umask "$_um"
        if [ "$_trc" -eq 0 ] && [ "$(tar -tzf "$_tmp" 2>/dev/null | grep -c .)" -eq "$_nf" ] && mv "$_tmp" "$_af" 2>/dev/null; then
          chmod 600 "$_af" 2>/dev/null
          while read -r _f; do rm -f "$_ad/$_f"; done < "$WORK/arch.list"
          _an=$((_an + _nf)); _adays=$((_adays + 1))
        else
          rm -f "$_tmp" 2>/dev/null
          echo "$(msg FOOT_ARCHIVE_FAIL "$_day" "$(head -1 "$WORK/arch.err" 2>/dev/null | cut -c1-120)")" >&2
        fi
      done < "$WORK/arch.days"
      [ "$_an" -gt 0 ] && echo "$(msg FOOT_ARCHIVE_DONE "$_an" "$_adays" "$_ad" "$HOST" "$_uh")"
      ;;
    *) echo "$(msg ERR_ARCHIVE_VALUE "$REPORT_ARCHIVE")" >&2 ;;
  esac
  [ "$MODE" = online ] && find "$REPORT_DIR" -maxdepth 1 -type f -name 'ns_quickcheck_*' -mtime +"$REPORT_KEEP_DAYS" -delete 2>/dev/null
fi
CLI_PW=""
exit $RC
