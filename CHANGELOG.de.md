# Changelog

Deutsch und führend. Englische Fassung: [CHANGELOG.md](CHANGELOG.md), spätestens zum Release nachgezogen. Release Notes je Release (englisch, zugleich Text des GitHub-Releases): `docs/releases/`. Das Regel-Changelog `ns_quickcheck.rules.changelog.md` wird nur deutsch geführt.

## v18.28 (2026-12-10)

Korrektur der README: Die Command-Policy für den Service-User enthielt `?`. Die NetScaler-CLI übernimmt das Zeichen nicht, die gespeicherte Policy erlaubte dann nur `whoami`; `show ns simpleacl` und `show ns runningConfig` wurden abgewiesen. Die Policy nutzt jetzt `*`, Abschnitt 3.1 beschreibt Prüfung und Ersatz für bestehende Installationen. Eine abgewiesene Abfrage von `show ns runningConfig` ist WARN statt INFO. Stock-Stand: 14.1-73.66 liefert `ns_monuploadd_err.pl` nicht mehr aus; fehlt die Datei dort, ist das OK, existiert sie, Gelb; fehlt sie auf einem Build ohne Eintrag, steht INFO statt nichts. Vergleich mit dem letzten Lauf: "Weggefallen" steht vor den weggefallenen Befunden. Regelstand 2026-12-10b: Ziel-Build 14.1-73.66 (veröffentlichter Build laut Lab-Installation), Bedingung von CVE-2026-120866 ohne Wortgrenze. Details: `docs/releases/v18.28.md`.

## v18.27 (2026-12-10)

Regelstand 2026-12-10: Citrix-Bulletin CTX697390 vom 10.12.2026 mit elf CVEs je Train (CVE-2026-141111 bis 141121), Fix ab 14.1-73.64, 13.1-64.43, 14.1-FIPS 73.64 und 13.1-FIPS 37.296. CVE-2026-141120 und 141121 gelten ohne Konfigbedingung: jede Appliance unter dem Fix-Build wird Rot mit `UPDATE`. CVE-2026-141110 betrifft die NetScaler SVM und ist nicht pruefbar. `RELEASED_14_1` ist leer, der Report nennt den Fix-Build des Bulletins als Ziel. Script und Kataloge sind bis auf die Versionsnummer unveraendert. Details: `docs/releases/v18.27.md`.

## v18.26 (2026-12-02)

Korrektur zu 18.25: Das Script stürzte auf der Appliance in Block 5 mit "Segmentation fault" ab. Ursache waren zwei neue Befehle, die auf oberster Ebene mit einer Klammergruppe vor einer Pipe begannen; daran scheitert der Parser der Appliance-Shell. Beide sind ohne Klammergruppe geschrieben, Funktion und Ausgabe sind gleich. `release.sh` weist die Form künftig ab, die README nennt `sh -n ns_quickcheck.sh` als Schritt nach dem Einspielen. Nur das Script ist geändert; Regelstand 2026-11-29 und Kataloge wie 18.25. Details: `docs/releases/v18.26.md`.

## v18.25 (2026-12-02)

Service-Konten: `SERVICE_USERS` nimmt lokale System-User anderer Werkzeuge aus dem Gelb "System-User neben nsroot" und aus dem Rot des Config-Diffs; ihre Zeilen bleiben als INFO sichtbar, eine neue oder geänderte Command-Policy eines Service-Kontos ist Gelb, die Bindung an `superuser` bleibt Befund. Simple ACLs: gezählt werden Regeln statt Ausgabezeilen, eine gescheiterte Abfrage ist WARN; am Befund "Sperre greift nicht" steht je Adresse die Regel mit Herkunft (`QUICKCHECK_BLOCK_ACL_PREFIX`, Vorgabe `qcb_`), Port, Restlaufzeit und Hits sowie die Liste der Sperrzeile, bei Zeilen des Sperr-Scripts ohne Regel "Keine Simple ACL aktiv". Sperrdatum wahlweise mit Uhrzeit (`YYYY-MM-DD HH:MM`), damit ist der Sperrtag entscheidbar. Hinweise des gelben Befunds je Gruppe, ohne festen Dateinamen. Vergleich mit dem letzten Lauf nur noch bei gleichem Fenster. Geändertes Verhalten: Die Command-Policy des eigenen Service-Users (`cp_<CLI_USER>_ro`) war im Config-Diff INFO und ist jetzt Gelb; der Befundtext "Simple ACLs vorhanden: n Zeile(n)" entfällt. Regelstand 2026-11-29 unverändert; Kataloge geändert; zwei neue Parameter. Details: `docs/releases/v18.25.md`.

## v18.24 (2026-12-01)

Zweite Sperrliste: `QUICKCHECK_BLOCK_LIST` (Vorgabe `/var/nssnapshot/ns_quickcheck_block.blocked_ips`) wird zusätzlich zu `ns_quickcheck.blocked_ips` gelesen; bei mehreren Zeilen je Adresse gilt das jüngste Sperrdatum, ein Sperrdatum in der Zukunft ist ungültig. RESULT mit `version=` und `block_list=`. Adresslisten: Kontozahlen für alle AAA-Adressen (bisher leere Werte sind jetzt gefüllt), neue Spalten `grund`, `konto_adressen`, `konten_norm` angehängt; `konten` zählt unverändert. Schnittstellen für lesende Werkzeuge in README 7.3.

## v18.23 (2026-12-01)

HTML-Report im ceterion-Layout: Kopf mit eingebettetem Logo, Farben der ceterion-Palette, Fuß mit Version, Regelstand und Projektadresse. Befundfarben und Schutz (Maskierung, kein Script, Content-Security-Policy) unverändert; Text-Report, JSON und Listen unverändert.

## v18.22 (2026-12-01)

HTML-Report: `REPORT_HTML=1` schreibt je Lauf zusätzlich `<report>.html` und die anon-Fassung, `--html <datei>` wandelt einen vorhandenen Text-Report um. Farbig nach Stufe, Befunde im Überblick, Details aufklappbar; jedes Zeichen aus dem Report maskiert, kein Script, Content-Security-Policy. Neue Kategorie `blocked_leak` in Laufliste und kumulierter Liste: jede Adresse des roten Befunds "Sperre greift nicht", vollständig; nicht in der Share-Datei.

## v18.21 (2026-12-01)

Sperre greift nicht: Tritt eine Adresse aus `ns_quickcheck.blocked_ips` an einem Tag nach ihrem Sperrdatum erneut auf, ist das ein roter Befund, über alle Quellen mit Zeitstempel (Access-Log, AAA, SSH) statt bisher nur als Gelb in der Dropper-Suche. Am Sperrtag und ohne Sperrdatum Gelb. Einträge ohne Datum nennt der Kopf als WARN mit Zeilennummern, dazu ein gelber Befund; kein Abbruch. ACTION wird mindestens `INVESTIGATE`. Neue Codes `BLOCK_LEAK_RED`, `BLOCK_UNSURE_YEL`, `BLOCK_NODATE_YEL`; `TRACE_DROP_BLOCK_LEAK_YEL` entfällt.

## v18.20 (2026-12-01)

Eigene und fremde Hostnamen: neuer Parameter `OWN_DOMAINS`; eigene Domains nur noch aus `OWN_DOMAINS` und `ns.conf`, nie aus Logzeilen. Hostnamen aus CSP-Reports und Responder-Zeilen, die nicht eigen sind, nennt der Report als INFO (Name, Zeilenart, Anzahl, Quelladresse); mit `OWN_DOMAINS` bleiben sie in den anon-Fassungen lesbar, ohne den Parameter wird der einzelne Name weiter maskiert. Einträge früherer Versionen für fremde Domains wirken nicht mehr.

## v18.19 (2026-12-01)

Anonymisierer nach dem Betreiber-Lauf von 18.18: registrierbare Betreiber-Domains als eigene Art `reg` in der Zuordnungstabelle (griff in 18.18 nicht, wenn der Name dort schon als Objektname stand), FQDN-förmige Objektnamen zählen mit, in der Punkt-Schreibweise wird der ganze Name samt Subdomains ersetzt, Konten in UPN-Form als Ganzes. anon-Reports aus 18.18 und älter vor Weitergabe prüfen.

## v18.18 (2026-12-01)

Injection-Quelle aus den Befundzeilen (Feld `Client_ip`), wenn das Access-Log für den Zeitpunkt fehlt; nur Zeilen mit genau einem solchen Feld zählen. Anonymisierer: FQDNs auch in den Schreibweisen mit `_` oder `-` statt Punkt und überall in der Zeile, dazu Namen unter der registrierbaren Betreiber-Domain. Ältere anon-Reports mit Injection-Befunden vor Weitergabe prüfen.

## v18.17 (2026-12-01)

Laufsperre: je Reportverzeichnis nur ein Lauf, ein zweiter endet mit Exit 4 ohne Report; verwaiste Sperren werden nach `LOCK_MAX_MIN` übernommen. Tagesarchive für häufige Läufe (`REPORT_ARCHIVE=day`, Vorgabe aus): Reportdateien abgeschlossener Tage je Tag in ein `tar.gz`, geprüft vor dem Löschen der Originale; Läufe der letzten `REPORT_UNPACKED_HOURS` und die kumulierten Listen bleiben offen.

## v18.16 (2026-11-30)

Adresslisten mit `konten`, `konten_ok`, `fehl_ohne_konto` je AAA-Adresse (Laufliste) und `konten_max`, `konten_ok_max` (kumuliert); Spalten angehängt, alte Zeilen bleiben lesbar; für die Schläfer-Entscheidung des Sperr-Scripts (ein Konto ist nie Spraying). Fehlversuche ohne Kontonamen zählen nicht mehr als Konto.

## v18.15 (2026-11-29)

Regelstand 2026-11-29 (nur ein Quellkommentar); Doku-Nachzug: Beispielreport in README 1 erzeugt und geprüft, Versionstabelle aus README 1 entfernt, Werkzeugtabelle und Lizenzhinweis in den Repo-READMEs, CREDITS mit Zscaler und geprüften Zeilenzahlen, PLATFORM.md ergänzt; Changelogs ohne "Geplant"; Namens-Ausschluss-Lint.

## v18.14 (2026-11-27)

Regelstand 2026-11-27: korrigierte CVE-IDs von CTX697305 mit `CVE_ALIAS` (Vergleich und JSON kennen alte und neue ID); Anonymisierer ignoriert Hostnamen unter vier Zeichen; Script-Changelog als Einzeiler je Version; Regelarchiv `docs/rules-history/`; `QC_NOW` dokumentiert.

## v18.13 (2026-11-25)

`nscli` meldet sich jetzt mit dem Service-Konto an (`CLI_TARGET`, `whoami`-Prüfung); bisher lief es per `%%` als interner Benutzer. README 3.1 mit Command-Policy und Abnahmetest neu; Lint.

## v18.12 (2026-11-13)

Loopback keine SSH-Brute-Force-Quelle (INFO); Core-Verzeichnisse nach neuester Datei datiert, alte Cores als INFO; leere Log-Zeile entfällt; Verdict-Ziel nennt den veröffentlichten Build. `docs/releases/VALIDATED.md` (erzeugt) statt Build-Nummern in den READMEs.

## v18.11 (2026-11-13)

Ein JSON-Objekt je offener CVE; Core-Verzeichnisse bis 2 min vor der Boot-Schätzung als Nachlauf; Logzeilen-Zählung nach Fensterfilter; Vergleichstexte ohne Logzeilen-Bereinigung. Regelstand 2026-11-13: CVE-Identitätskonflikt CTX697305 dokumentiert, Texte 120868/111348, Bedingungen 111347/111349.

## v18.10 (2026-11-13)

Fensterfilter der Absturzprüfung auf FreeBSD wirksam (awk ohne `{n}`), Plattform-Lint dafür; CVE-Zeilen mit Code je CVE im Vergleich; `RELEASED_<train>` für den veröffentlichten Build; Regelstand 2026-11-12b mit Stock-Hash 14.1-73.58.

## v18.9 (2026-11-12)

Regelstand 2026-11-12: CTX697305 mit 28 CVEs (Fix 14.1-73.57, 13.1-64.39, FIPS 73.58 und 37.293); CVE-2026-120868 ohne Konfigbedingung. Script unverändert.

## v18.8 (2026-11-06)

Absturz-Ereignisse vor dem Fensterbeginn werden verworfen; Reichweite des Logbestands aus der ersten lesbaren Datumszeile; Testhaken `QC_NOW` für Fixtures mit Fenstergrenzen.

## v18.7 (2026-11-06)

Windows-Zeilenenden in Betreiberdateien werden beim Einlesen entfernt und gemeldet; Fehlermeldungen vor dem Katalog-Laden lesbar.

## v18.6 (2026-11-06)

Profilmarken je Teilprüfung in Block 4; Nicht-ASCII in INFO-Werten bereinigt; CSP-Befundtext und README 15 präzisiert. Anonymisierer tokenbasiert (unabhängig von der Tabellengröße). Prüfungen: Sequenzlauf mit Referenzen für JSON, Kontendateien und kumulierte Listen, Laufzeit-Fixture mit 2000 Adressen, sieben neue Fixtures.

## v18.5 (2026-11-05)

Anonymisierer mit einem Muster je Klasse (Minuten auf Sekunden), `anon_add` gebündelt; Kontendateien ohne anon-Fassung (`ANON_ACCOUNTS=0`, bei Bedarf `--anon <datei>`); `QC_PROFILE` mit Start, Ende, Dauer je Block, auch im JSON; Config-Vorlage zweisprachig mit Lint.

## v18.4 (2026-11-05)

`msg()`: Endlosschleife bei Werten mit `%<ziffer>` (URL-kodierte Payloads) seit 18.0 behoben; Platzhalter-Bereinigung nur in der Vorlage (`%2527` blieb nicht erhalten). Lint `msg-percent` in `release.sh`.

## v18.3 (2026-11-05)

Laufzeit: Logcache (`LOG_CACHE_MAX_MB`), CSP-Block in einem Durchlauf, `QC_PROFILE=1` mit Sekunden je Block, VIP-Fallback auf `add cs vserver`.

## v18.2 (2026-11-05)

CSP-Reports: Grundlast-INFO, `CSP_SCAN_LEVEL`, "Zu tun" mit Firewall-Suche (lokales Zeitfenster, VIPs, Access-Log-Gegenprobe). Versionsregel: jede Änderung an Script, Regeldatei oder Katalog ergibt eine neue Version; Release-Notes gelaufener Stände sind eingefroren.

## v18.1 (2026-11-05)

Sammeladressen: Adressen mit vielen erfolgreichen Anmeldungen vieler Konten (`AAA_SHARED_OK`, `AAA_SHARED_USERS`) sind Proxy, NAT oder Carrier; ihre Fehlversuche werden als INFO geführt (`aaa_shared`), kontenbezogene Prüfungen bleiben. Kategorie `trusted_aaa_sleeper`. Empfehlung je Adresse unter Schläfer- und Spraying-Zeilen (Erfolge der Adresse, Konten ohne Erfolg, Lage A bis E). nFactor: Fehlversuch nach bestandenem erstem Faktor desselben Kontos ist ein Nutzer mit falschem Passwort (`aaa_factor_ok`, Empfehlung F; Faktor-Zeilen lokal nur mit `audit logLevel ALL`). Später Erfolg: Erfolg desselben Kontos von derselben Adresse innerhalb `AAA_OK_WIN_LATE` (24 h) nach dem letzten Fehlversuch ist ein Nutzer (`aaa_late_user`, Empfehlung G). Shell-Aktivität aus `bash.log` (nur mit `SHELL_CHECK=1`, interaktive TTYs, Befehle begrenzt) (Sitzungen, Login-Korrelation, `SHELL_SUSPECT_RE`, `shell_sessions`/`shell_suspect` in RESULT), `AAA_FACTOR_LOG`. Scanner-Payloads in CSP-Reports als eigener Befund (`csp_scanner`, Quelle über den CSP-Report-Pfad), Gateway-FQDN anonymisiert. Regelstand 2026-11-05d (`AAA_OK_RE`: ein oder zwei Leerzeichen vor `Context`, `X509`-Diagnosezeile und `AAA LOGIN REQ`-Anfragen ausgeschlossen, die seit 17.28 als Erfolge zählten und eine Adresse nach einem Fehlversuch als Nutzer einstufen konnten; auf 14.1-73.49 wurden vorher keine Erfolge gezählt). Fehler behoben: `msg()` vor dem Katalog, `--anon` aus Pipes, Konten aus Erfolgszeilen in der Zuordnungstabelle. Treffer gegen Proxy: "Erfolg nach Fehlserie" braucht Maschinen-Takt oder genau ein Erfolgskonto; Kontenzahl allein macht auf einer Sammeladresse keine Maschine. Kontonamen normalisiert (Kleinschreibung, Domänenpräfix). `code` je Befund im JSON wird jetzt wirklich ausgegeben (in 18.0 angekündigt, aber nicht geschrieben). Abdeckung gegen Rotation (`coverage=partial`, wenn der Logbestand nicht bis zum Fensterbeginn reicht). Vergleich mit dem letzten Lauf: neue und weggefallene Rot-/Gelb-Befunde, `new=<n>`, `gone=<n>`. Kontendateien: `_accounts.tsv` (je Konto, Lage A bis G), `_logons.tsv` (Zeitachse), `ns_quickcheck_observed_accounts.tsv` (kumuliert, Ereignisse einmal gezählt) mit anon-Fassungen; Gelb bei Konto mit Fehlversuchen an `ACC_DAYS_MIN` Tagen ohne jeden Erfolg. `[TRUST]` kompakt (ein Block, eine Zeile je Adresse; Warnung "war als Angreifer gefuehrt" einmalig). Sitzungsgeheimnisse (`Session Key`, `NSC_*`, `SESSID`) maskiert. Fixtures `shared`, `shared-hit`, `nfactor`, `late`.

## v18.0 (2026-10-31)

Nachrichtenkatalog: alle Texte in `ns_quickcheck.msg.de` und `ns_quickcheck.msg.en`, `--lang de|en` und `LANG_QC`, Rückfall je Key auf Deutsch; `code` je Befund im JSON, `lang` und `msg_sha256` in RESULT; deutsche Ausgabe byteidentisch zu 17.44 (Referenzreports in `docs/testdata/reference/`, geprüft von `release.sh`); sechs Stellen, an denen das Script seine eigene Ausgabe parste, auf Datenfelder umgestellt. Regelstand 2026-10-28e unverändert.

## v17.44 (2026-10-30)

Vier Fehler aus der Katalog-Durchsicht für den V18-Sprachumbau: doppeltes Sperrdatum in der Injection-Quellenliste ("Sperre ab 2026-10-202026-10-20"); Verdict bei offener SAML-CVE nannte "Ziel: 14.1-." (Variable nie gesetzt, jetzt Ziel-Build des Trains); toter Mitigation-Satz im INVESTIGATE-Zweig entfernt; `--compare` wendete die Whitelist auf Zeilen mit vorangestelltem NEU/GEAENDERT an, verankerte `webfile`-Regeln griffen nicht. Regelstand 2026-10-28e unverändert.

## v17.43 (2026-10-28)

Leere Boot-Cores (INFO) zählen nicht mehr als Core-Beleg; ohne Ereignis kein Gelb-Block.

## v17.42 (2026-10-28)

Cores: komprimierte Dateien dem Ereignis zugeordnet; Verzeichnis-Cores `/var/core/<n>` leer und kurz nach Boot als INFO (`CORE_BOOT_LEVEL`), sonst Gelb; Verdict-Satz zur Mitigation nur bei offener CVE; Regelstand 2026-10-28e mit Stock-Hash 73.49. Freeze.

## v17.41 (2026-10-28)

Abstürze: jedes Ereignis mindestens Gelb; Rot bei nsaaad mit SAML ab dem zweiten Ereignis am Tag, httpd bei offenem PHP2Shell, nsppe mit DTLS, drei Ereignissen eines Prozesses am Tag, demselben Prozess an drei Tagen (`ns_quickcheck_observed_crashes.tsv`), Anfrage von außen in den 120 s davor (`crash_trigger`). Neue Belege: Apache-Worker-Abstürze (`HTTPERR_CRASH_RE`), Core ohne Logzeile, Kernel-Panic (`KERNEL_PANIC_RE`), Speicherdruck (`KERNEL_MEM_RE`), Neustart ohne Befehl. `crashes=` in RESULT. Regelstand 2026-10-28d.

## v17.40 (2026-10-28)

Pitboss-Prozesszeilen (`proc <name> (<pid>) SIGNALED` / `EXITED with status 0x8b`) im Ereignis, Signal aus dem Exit-Status; Ereigniszeiten einheitlich aus dem Syslog-Kopf (Lokalzeit). Regelstand 2026-10-28c.

## v17.39 (2026-10-28)

Prozessabstürze: Restart-Zähler je Ereignis, Core-Belege als Dateien `/var/core/<proc>-<pid>` und Verzeichnisse, je Ereignis angehängt; Regelstand 2026-10-28b mit drei weiteren Pitboss-/Kernel-Zeilenarten aus dem Lab.

## v17.38 (2026-10-28)

Verdict nennt offene CVEs, Bulletins und Ziel-Build; `vuln96` nur noch CTX697096, neues Feld `vuln_open`; Anmelde-Zusammenfassung mit Konto je Quelle; Anonymisierung maskiert Hostnamen aus URLs und NT-/DNS-Domänen aus Config-Werten (Lab-Lauf: StoreFront-URL und Domäne standen im Klartext).

## v17.37 (2026-10-28)

CVE-Tabelle: Fix-Build `pending` (kein Fix-Build veröffentlicht, jeder Build des Trains verwundbar), `rules-apply.sh` 2.5, Format 2 1.4. Research-Prompt v17 (Fix-Builds nur aus dem CTX-Artikel, `pending`, "Updated On" lesen), Regel-Prompt v8 (echter Schnitt auf Format 2). Kleinkram: Testlog-Platzhalter `1.1.1.1` ersetzt, `docs/testdata/README.md` ohne gelöschte Stände, Runbook Schritt 7 nur Citrix-IoC-Scan, `release.sh` räumt Zuordnungstabellen vor der Laufdatei-Prüfung.

## v17.36 (2026-10-27)

Regelstand 2026-10-28: Fix-Builds für PHP2Shell (CTX697263, Update vom 27.10.) auf 14.1-73.49, 13.1-64.32, 14.1-FIPS 73.49, 13.1-FIPS 37.286 korrigiert; die Stände 2026-10-23 und 2026-10-27 hatten die Fix-Builds des SAML-Bulletins eingetragen und Appliances auf 73.41 bis 73.46 fälschlich als gefixt gemeldet. Fixtures für gefixte Appliances auf 73.49.

Zeitstempel je Web-Datei über perl (awk-`strftime` fehlte auf der Appliance), Plattform-Lint 4 gegen GNU-awk-Funktionen; Verzeichnisregeln der Whitelist nicht empfohlen (INFO im Kopf, ACHTUNG-Block in WORKFLOW beider Sprachen, Vorlage nur mit Pins).

## v17.35 (2026-10-27)

`--pin-all <pfad>` (Pin-Zeilen für alle Dateien, nicht nur Code); WORKFLOW beider Sprachen mit Abschnitt "Whitelist: mit Hash je Datei".

## v17.34 (2026-10-27)

Whitelist mit drei Regelformen (Verzeichnis `/`, Datei `$`, Datei mit Pin `$@sha256=`); Verzeichnisregeln decken keinen Code ab, Dateiregeln auf Code nur mit Pin; WARN nur noch für Regeln, die keiner Form entsprechen. `--pin <pfad>` erzeugt Pin-Zeilen. Web-Dateien mit Änderungszeit, vollständig im Report, ab 20 je Verzeichnis gruppiert. Zuordnungstabelle übergeht ungültige `user`-/`mail`-Einträge beim Laden. README 15 Howto Whitelist als Fünf-Schritte-Anleitung, Vorlage neu.

## v17.33 (2026-10-27)

Anonymisierer: Konten unter 3 Zeichen und reservierte Reportwörter kommen nicht in die Zuordnungstabelle (vorher machte ein Konto `info` aus `[INFO]` ein `[userNNN]`, ein Konto `-` ersetzte jeden Bindestrich). Web-Dateien: Einordnung über alle geänderten Dateien statt nur die angezeigten; ausführbare Dateien nie als Theme-Anpassung, eigener Hinweis "Diff gegen Vorversion". Whitelist: Hash-Pin `webfile:<regex>@sha256=<hash>`, WARN bei Regeln ohne `$`, Kopfzeile "Whitelist: nicht vorhanden". Zeitspanne der Sondierung chronologisch. Fixture `aaa-dup` (Doppelzählung über `ns.log` und `messages` ausgeschlossen).

## v17.32 (2026-10-27)

Selbsttreffer beseitigt: `nsprofmon_mgmt.pl`-Zeilen (CPU-Momentaufnahmen mit den Kommandozeilen von grep und perl des Quickcheck samt Suchmustern) werden beim Lesen der Syslog-Familie abgezweigt und nur noch mit `SUSPECT_PROC_RE` geprüft; identische Zeilen aus `ns.log` und `messages` zählen einmal. Block 4 zeigt deshalb weniger Treffer als 17.31, nicht weil weniger passiert. Prozessabstürze generisch als Ereignisse je Prozess und PID (Pitboss, Kernel, `/var/core/<n>`), Regelstand 2026-10-27 mit verankerten Mustern; nsaaad wie bisher bewertet, httpd mit Bezug CTX697263, nsppe mit DTLS Rot. Anonymisierte Adresslisten (`_ips_anon.tsv`, `ns_quickcheck_observed_ips_anon.tsv`) und Share-Datei `_share.tsv` für die Weitergabe an ceterion (belastbare Kategorien, keine Appliance-Kennung). Testlog `pitboss-crash.log`, Fixture `crash`.

## v17.31 (2026-10-27)

Vertrauensliste `ns_quickcheck.trusted_ips` (`adresse ; bis ; Bemerkung`, `--trusted`): vertraute Adressen gelten bei Management, SSH und Anmeldefehlern als intern, fallen aus Versuchs-Befunden heraus und erscheinen gesammelt als `[TRUST]` in Blau ohne Verdict-Wirkung (`TRUST_LEVEL=yellow` macht Gelb daraus); Wirkungs-Befunde bleiben Rot. Ablaufdatum, Konflikt mit der Sperrliste als WARN, einmaliges Gelb beim Wechsel von Angreifer- zu Vertrauensliste, `trusted_<art>` in den Adresslisten, `trusted_seen=` in RESULT, Liste `trust` im JSON. Fußzeile mit Werkzeug, Version, Regelstand und Quelle (`FOOTER=1` Vorgabe), `source_url` im JSON. Fixture `trusted`.

## v17.30 (2026-10-23)

CTX697263 (PHP2Shell, CVE-2026-109618 und 109619 im Management-Portal), Regelstand 2026-10-23. Script: `vuln63` in RESULT; Block 2 zeigt Management-Adressen und die Citrix-Mitigation (DENY-ACLs auf Port 80/443, `MGMT_ACL_RE`); Block 4b prüft PHP-Speicher- und Fatal-Muster auch im `admin_ui` (`HTTPERR_PHP_ANOMALY_RE`, Schwelle `PHP_ANOMALY_MIN`): INFO auf gefixtem Build, Gelb auf verwundbarem, Rot mit neuer PHP-Datei im Fenster (Block 5). Heuristik, keine veröffentlichte Signatur. Testlog `httperror-php.log`, Fixture `php2shell`. Bestehende Prüfungen unverändert.

## v17.29 (2026-10-21)

Erstes Release nach dem zurückgezogenen v15.1; Regelstand 2026-10-22b. Die Einzelschritte 17.0 bis 17.29 stehen im Kopf des Scripts, die Release-Notes in `docs/releases/`.

**Regeldatei und Herkunft**
- Regeldatei Format 2: jede Indikatorzeile trägt Quelle, Veröffentlichungsdatum, Fundstelle beim Erstautor und Regelstand; Zeilen ohne Fundstelle sind inaktiv. Verbindliche Beschreibung `docs/rules-format-2.md`, Lint in `rules-apply.sh` und `release.sh`
- Herkunftsprotokoll `ns_quickcheck.rules.provenance.csv/.md`, aus der Regeldatei erzeugt bei jedem Release
- Regelstand 2026-10-20: nur belegte Werte (111 Indikatoren, 40 CVE-Zeilen); Zusammenstellungen Dritter gelten als Verweis, nicht als Quelle
- Werte aus Blöcken Dritter eines Community-Checkers entfernt (siehe Regel-Changelog 2026-10-19); `CREDITS.md` neu, README-Abschnitt Credits

**Custom-Datei des Betreibers**
- `ns_quickcheck.rules.custom` neben der Regeldatei, additiv geladen, nie verteilt, bleibt beim Update; IOC-Block und CVE-Block; identische Zeilen einmal, abweichende beide, das strengere Ergebnis zählt; Kopfzeile und RESULT (`custom`, `custom_sha256`, `cve_custom`, `cve_conflict`)
- `docs/rules-apply.sh` 2.3: `<ziel> <patch>` sichert als `<ziel>.bak_<stand>` und aktualisiert an Ort und Stelle; Dubletten, Fundstelle, CVE-Zeilen geprüft; Hinweis bei Abweichung zur Regeldatei
- WORKFLOW beider Sprachen neu: Betreiber pflegt Indikatoren und Fix-Builds in der Custom-Datei

**Reports, Anonymisierung, Adressen**
- Terminal zeigt alles, was in den Report geht; `--brief` für die Kurzfassung
- Je Lauf anonymisierte Fassung (`_anon.txt`, `_anon.json`, Dateiname mit Ersatzhost) nach Zuordnungstabelle `ns_quickcheck.anon.<host>.map`: Adressen, Hosts, User, Domains, Objektnamen, Themes; `--anon <datei>` für Logauszüge
- 17.12: `--anon` auch für `ns.conf`: Geheimnisse hinter Secret-Parametern, Passwort-Hashes, SNMP-Communities werden ohne Tabelle `***`; FQDNs, Zertifikatsdateien, DN-Komponenten, Server-Namen in der Zuordnungstabelle; Kommentarzeilen reduziert
- Adressliste je Lauf (`_ips.tsv`, im JSON `observed_ips`) und kumuliert je Appliance (`ns_quickcheck_observed_ips.tsv`)
- JSON je Befund `text` und `details`, `mitigation_hits`
- Erklärzeilen je Befund; 17.17: Befundblöcke mit festen Beschriftungen (Wann, Ergebnis, Download-Host oder Adresse mit Sperrliste, Regeldatei und Adressliste, Quelle, Zu tun) für Injection, Dropper-Anfragen und Web-Dateien; vor RESULT die Adressen dieses Laufs mit Status gegenüber dem Bestand und Sperrliste; Quelle beim Treffer auf Payload-Pfad

**Bewertung**
- 17.16: Sperrliste im Format `adresse ; seit ; Bemerkung`, Befundtext "Sperre ab DATUM", Bemerkung nur im Original-Report; Datumsroutine in perl (BWK-awk kennt keine Intervalle, Plattform-Lint 3), nicht bestimmbares Datum heißt "Abdeckung nicht prüfbar"
- 17.15: Sperrliste akzeptiert Zeilen ab zwei Feldern (wo als Freitext, Datum optional), meldet übergangene Zeilen; Fix: Kommentarreduktion der ns.conf-Anonymisierung löschte die Kopfzeile der anon-Reports
- 17.13: Sperrliste des Betreibers `ns_quickcheck.blocked_ips` plus ACLs der Appliance; Befunde zu gesperrten Adressen vor dem Sperrdatum werden ORANGE "abgedeckt" statt Rot, Requests nach dem Sperrdatum GELB "Sperre greift nicht", aktive Verbindungen bleiben Rot; Adresslisten mit Spalte gesperrt, RESULT `orange=` und `blocked_seen=`, JSON-Liste `orange`; Fixture `blocked`
- 17.11: Dropper-Block erkennt Dropper-Suche (mehr als zwei verschiedene Paketnamen von einer Adresse oder Kommandozeichen im Query-String) und meldet Rot statt Gelb; Detaillisten in Terminal und Report vollständig, `DETAIL_MAX` in der Config begrenzt bei Bedarf
- Verdict-Vokabular `OK`, `UPDATE`, `INVESTIGATE`, `FORENSICS_FIRST`
- Fix: SAML-abhängige CVE (CVE-2026-107406) setzte `vuln79` nicht; Fix: `EOL_RELEASES` wurde nie ausgewertet; Fix: IP-Indikatoren trafen als Teilstring; `OUTRE` mit Grenzen

**Betrieb**
- Fix 17.10: BSD-sed kennt `\t` nicht; kumulierte Adressliste blieb auf der Appliance leer, "Verwundbar"-Zeilen fehlten im JSON. Umgestellt auf awk und printf, Plattform-Lint 2 dagegen
- Arbeitsverzeichnis `$BASE_DIR/tmp` statt `/tmp` (Root-Dateisystem lief bei `--compare` voll), Platzprüfung, konfigurierbar `WORK_BASE`
- Optionen mit Wert brechen ohne Wert mit Exit 3 ab
- Fixture-Gate prüft RESULT-Felder; Fixtures `eol` und `custom`; Testlogs im echten httpaccess-Format und Negativtest

**Dokumentation**
- README neu (Schnellstart, Verdict-Entscheidungstabelle, Optionen, Sicherheitsbetrachtung, FAQ, Glossar); unversionierte Dateinamen im Repo, Versionen im Dateikopf; Regel-Changelog beginnt mit dem ersten veröffentlichten Regelstand

## v15.1 (2026-10-19, Release zurückgezogen; Anlass siehe Regel-Changelog, Eintrag 2026-10-19)

Erstes öffentliches Release. Script V15.1 (validiert auf 14.1-73.41 und 14.1-73.46), Regeldatei 2026-10-16b.

- 15.1: httpd.conf mit mtime abseits der Boot-Zeit ist nur noch ROT, wenn der Inhalt einen Befund hat (Alias in Gateway-Pfade, PHP-Handler oder -Flags); sonst GELB mit Hinweis auf Installation oder Upgrade. Fehlalarm beim Abnahmelauf am 19.10. auf der frischen 14.1-73.46 vom 14.10.: `installns` hatte httpd.conf um 10:38 geschrieben, die Datei wird nicht bei jedem Boot neu erzeugt, der Inhalt war sauber, das Verdict trotzdem FORENSICS_FIRST

- Regeldatei: alle acht CVEs aus CTX697096 mit Bedingungen im Bulletin-Wortlaut, CTX697174, CTX697191; 153 Adressen, 19 Domains, 38 Hashes, Payload-Pfade aus Unit 42, CERT-EU, LevelBlue, watchTowr, SOCRadar, einem Community-Checker (MIT, seit 2026-10-19 nicht mehr verwendet) und cisagov/SIGMA_Rules 261399 r1; vorbereitete Variablen `SCANNER_IP_RE` und `PAYLOAD_HASHES` für V16
- Tests: `docs/release.sh` mit Plattform-Lint, 29 Testlog-Erwartungen, zwei Fixtures (clean, compromised); Herkunft je Testzeile in `docs/testlogs/herkunft.md`
- Bekannte Lücken (V16): `--anon`, `HTTPD_SUSPECT_RE`, `BACKDOOR_USER_RE` (`sec_monitor` ist noch fest im Script), Auswertung von `SCANNER_IP_RE` und `PAYLOAD_HASHES`, Portbereiche für Listener, Inhaltsprüfung von Webdateien; Snapshot und Collector folgen als eigene Repos

## 2026-10-16 - Regeln 2026-10-16 bis 2026-10-16b, Recherche-Prompt v11 bis v13, Release-Paket

- Regeldatei 2026-10-16: Payload-Pfade `ns_helper`, `.ns_helper`, `/tmp/.p` (Huntback, via Community)
- Regeldatei 2026-10-16b: cisagov/SIGMA_Rules hat die Regel am 13.10. als 261399 r1 neu veröffentlicht (modified 2026-10-07); 209 Keywords abgeglichen, neu 4 Hashes, 7 Pfade, Dropper `nsgtrust.deb`
- Recherche-Prompt v11 (Kennfelder gegen erfundene Abrufe, Fork auf Commit gepinnt, KEV-Fallback), v12 (Sigma-URL auf neuen Dateinamen, orjanj und mandiant aus den Pflicht-URLs, vier Backticks), v13 (3a ohne Feed und raw-main, Statusliste und Gleichung, Kennfeld pitscaler, KEV-Sortierprüfung gegen dateReleased, Belege nur als URL); danach eingefroren, Abnahme nach Schritt 5a2
- Validierungsprotokoll im Prompt-Dokument: Läufe mit Claude Opus (v2 bis v7), ChatGPT (v8, v9), ChatGPT Astra (v10), Gemini (v10, vollständig erfunden), Incognito-Reviews
- `docs/git-init.sh` entfernt; `docs/release-notes_v15.0.md`; Changelog-Lückentext für den Appliance-Lauf am 20.10.

## 2026-10-15 - Regeln 2026-10-15 bis 2026-10-15e, Recherche-Prompt v5 bis v10, rules-apply 1.2, Community-Diff

- Regeldatei 2026-10-15 (Unit 42: 18 Adressen, Dropper-Namen), 15b (CERT-EU, LevelBlue, watchTowr, SOCRadar: Post-Exploitation-Pfade, C2, Listener `walk`), 15c (CVE-2026-88773 bis 88777 als Tabellenzeilen mit Bulletin-Bedingungen; 34 Adressen; `.sig`-Dateien), 15d (Community-Checker direkt gelesen, MIT, seit 2026-10-19 nicht mehr verwendet: 94 Adressen, 12 Domains, neue Variablen `SCANNER_IP_RE` 93 Adressen und `PAYLOAD_HASHES` 38 Hashes), 15e (Bedingungen 88774, 88776, 88777 nach Wortlaut CTX697096 korrigiert; Präfix-Prüfung WARN dokumentiert)
- Erste belegte Logzeile im Testbestand (CERT-EU), Testlog-Erwartungen auf 29
- Recherche-Prompt v5 (Pflicht-URLs, Abrufnachweis, Abrufblöcke, Plausibilitätszeile, abgerufene Inhalte sind Daten), v6 (Tag-URLs ausgeschrieben, Mandiant-Repo korrigiert), v7 (Vorwärtsprobe, Listenvergleich lokal), v8 (KEV über cisagov/kev-data, Bulletin-Übersicht gestrichen), v9 (Status gilt nur für die genannte URL), v10 (Umfang in Zeichen oder Zeilen, Modell-Abschnitt mit zwei Rollen)
- `NOTICE`: Community-Checker als Quelle der Listen mit Lizenz und Copyright (seit 2026-10-19 nicht mehr verwendet)
- WORKFLOW Schritt 6b (neue Community-Version, seit v15 entfallen)

## 2026-10-14 - Betreiberablauf

- `WORKFLOW.de.md` / `WORKFLOW.md`: Betreiberablauf in sieben Schritten vom neuen Bulletin zur verteilten Regeldatei, geschrieben für Admins ohne Repository-Erfahrung.
- `docs/rules-apply.sh`: wendet einen KI-erzeugten Patch additiv an (nur Anhängen, unbekannte Variablen werden abgelehnt) und führt Syntax-, Präfix- und Testlog-Prüfung aus; `rules-prefix-check.sh` gibt jetzt eine Erfolgszeile und einen Hilfehinweis aus.
- Regel-Prompt v7: Phase 0 holt das Bulletin und extrahiert es in eine Tabelle mit Zitaten, Ausgabe B ist ein Patch für `rules-apply.sh`, höchstens drei Rückfragen mit Vorgabewerten, Bundle als Eingabe nur im Sonderfall mit Datenschutzregel. README v21.

## 2026-10-14 - Dokumentation

- Recherche-Prompt v3: Regel-Diffs von SigmaHQ und signature-base, Hash-Abfragen bei VirusTotal, Feldquellen, Quellenregel nach Wirkung im Prompt. README v20: VirusTotal-Abfrage mit Upload-Verbot im Runbook; "Kunde" durchgehend durch "Betreiber" ersetzt. Issue-Vorlagen zweisprachig; Kontaktlinks aus config.yml entfernt (GitHub stellt mailto-Links nicht dar).

## 2026-10-14 - v15.0

- `SECURITY.md`, Issue-Vorlagen (Fehlalarm, übersehener Indikator) und Kontaktadressen ergänzt; v15.0 validiert auf 14.1-73.46 (Lab, online).
- v14.0 validiert auf 14.1-73.46 (Lab, online und offline). Fix: Der Zweig für einen passenden Hash rief eine nicht definierte Ausgabefunktion auf (seit 12.0, sichtbar erst auf einem Build mit Stock-Hash). `docs/release.sh` prüft Ausgabeaufrufe jetzt gegen die definierten Funktionen.

## 2026-10-14 - v14.0, Regeln 2026-10-14b

- v13.0 validiert auf NetScaler 14.1-73.46 (frische Lab-Installation): Fixtures clean und compromised, Online-Lauf, kein Absturz.
- Lab-Befund: `ns_monuploadd_err.pl` wird vom Daemon `/netscaler/monuploadd` aufgerufen (von pitboss überwacht), nicht von cron. v14.0 bewertet den Elternprozess dreistufig (Daemon INFO, cron Gelb, sonst Rot) und meldet Shell- oder Downloader-Kindprozesse des Scripts als Rot. Regeln 2026-10-14b ergänzen `SUSPECT_PROC_PARENT_OK_RE`, `SUSPECT_PROC_CHILD_RE` und den ersten Stock-Hash (`ns_monuploadd_err.pl`, 14.1-73.46).

## 2026-10-14 - v13.0

- `ns_quickcheck.conf` und `ns_quickcheck.whitelist` werden als `.example`-Vorlagen ausgeliefert, damit ein Update keine Betreiberdateien überschreibt; Update heißt nur Script und Regeln. Das Regel-Changelog trägt den SHA-256 des Stands 2026-10-14.
- Fix: SIGSEGV der NetScaler-Shell in Block 5 (Klammergruppe in einer Kommandosubstitution in der System-User-Prüfung, seit 10.0 vorhanden und nie auf einer Appliance gelaufen). Lint in `docs/release.sh` ergänzt, Plattformregel erweitert. Gefunden beim Lauf der Fixtures auf einer Appliance.

## 2026-10-14 - v12.0, Regeln 2026-10-14

- Fixtures `docs/testdata/fixtures/clean` und `compromised` mit erwarteten Verdicts; `docs/release.sh` führt sie nach `--testlog` aus. README 4.1 nennt je Option ein Beispiel mit Standardpfad. Prüfung der Dropper-Pfade hinter die Injection-Erkennung verschoben, damit die rote Stufe greift.
- Regeln 2026-10-14 aus der CISA-SIGMA-Regel CMA_SIGMA_Citrix_CVE_2026_8871 (2026-09-29), Sygnia und Unit 42: `b64decode`, `INDEX:`, `c88771.json`, neu `SUSPECT_PROC_RE`, `DROPPER_PATH_RE`, `STOCK_HASH_FILES`/`STOCK_FILE_HASHES`; Hinweis zu den acht CVEs aus CTX697096.
- v12.0: Prozessprüfung mit Elternprozess (`cron` Gelb, sonst Rot), Anfragen auf Dropper-Pfade je Quelladresse (Gelb, Rot mit Injection), Hashes von Systemdateien (INFO, bis ein Stock-Wert vorliegt). Grundsatz: Empfindlichkeit vor Spezifität, unsichere Stock-Zustände werden Gelb mit Begründung gemeldet.
- Testlogs erweitert (Zeilen von CISA, Unit 42, Sygnia; Grenzfälle bei Namen in `clean.log`; `admin-audit.log`), `--testlog` deckt jetzt `DROPPER_PATH_RE` und `SUSPECT_PROC_RE` ab: 29 PASS.
- Copyright-Vermerk vereinheitlicht auf `Copyright 2026 ceterion AG`, Autor in NOTICE genannt; NOTICE nennt die Indikatorquellen und hält fest, dass kein Code Dritter verwendet wurde. Das Regel-Changelog trägt SHA-256 für alle archivierten Stände.

## 2026-10-13 - v11.0, Regeln 2026-10-09d

- `--testlog`: prüft die Logmuster der Regeldatei gegen `docs/testlogs/` und `expected.txt` (PASS/FAIL, Exit-Code). Pflicht vor jeder Regeländerung; `docs/release.sh` führt es aus.
- `docs/testlogs/`: eine Datei je CVE, `clean.log` als Fehlalarm-Test, `expected.txt`, `herkunft.md` mit Herkunft je Zeile (konstruierte Zeilen markiert, sie werden durch gemeldete oder Lab-Zeilen ersetzt).
- Prompts: Recherche v2 fordert wörtliche Logzeilen mit Quelle; Regeln v6 verlangt je Muster eine Testzeile und eine Erwartung.

Releases: Tag `v<major>.<minor>` für das Script, `rules-<datum>` für die Regeldatei (Konvention bis 2026-10-19; seitdem nur Script-Tags, der Regelstand steht mit SHA-256 im Regel-Changelog). Details je Änderung im Script-Kopf und in `ns_quickcheck.rules.changelog.md`.

## 2026-10-09 - v10.0, Regeln 2026-10-09d (Abspaltung des Repos, nicht veröffentlicht)

- `ns_quickcheck.sh` als unversionierte Kopie von `ns_quickcheck_V10.sh` für den Betrieb, synchron gehalten durch `docs/release.sh`; Regeln 2026-10-09d erlauben den unversionierten Namen in `ALLOWED_CRON_RE`. Dokumentation und Prompts bleiben nur versioniert.
- Repository `netscaler-quickcheck` aus der NetScaler Integrity Baseline herausgelöst; Snapshot und Collector folgen getrennt.
- README v13: zugehörige Repositories mit Funktion, Stand, Roadmap und Schnittstellen; optionale CLI-Ebene ohne Snapshot; Quellenregel für sekundäre Indikatoren.
- Regeln 2026-10-09c: Herkunft der Community-Indikatoren als Sekundärquelle markiert; 2026-10-09b: `72.5.65.111`, `v5v.in`; 2026-10-09: CTX697191 / CVE-2026-107406 mit rollenabhängigen Fix-Builds (SP ab 73.37/64.23, IdP ab 73.46/64.29).
- Prompt v5 und README 7.1: Quellenregel nach Wirkung eines falschen Eintrags (Bulletin nur für Builds und CVE-Zeilen; Quellen mit beobachteter Zeile für Logmuster; Sekundärquellen zulässig für Pfade, Hashes, Adressen, Domains). Recherche-Prompt v1.
- `docs/rules-prefix-check.sh` ersetzt den früheren, fehlerhaften Befehl für die Präfix-Prüfung.

## 2026-10-08 - v10.0 (nicht veröffentlicht)

- 10.0: Befunde eines Abnahmelaufs auf einer Produktivappliance: Passwort-Hashes im Diff zu `ns.conf.0` maskiert, `CLI_USER` automatisch als Service-User zugelassen, Whitelist-Typ `mitigation:`, `--compare cron`. Regeln 2026-10-08e betreiberneutral.
- 5.0 bis 8.0 (Lab, 14.1): Absturz der NetScaler-sh bei `$( { ...; } | ... )` behoben; Stock-Zustände von 14.1 (PHP-Handler, Listener, Aliase, Shell-Audit, Profiler-Zeilen) als Regeln statt als Befunde; Burst-Regel für Web-Dateien; Alias-Prüfung über das Ziel.
- 3.0 und 4.0: CVE-Tabelle in der Regeldatei, Diff zu `ns.conf.0`, Deltas der Hit-Counter, Hash von Script und Regeln, `--ki-bundle` mit Anonymisierung und Selbstprüfung.
- 2.0: Config-Schichtung, Report als Text und JSON, Whitelist, Abgleich der Zeitzone, `--compare`, ausgehende Verbindungen, Hinweis auf den HA-Partner.

## 2026-10-06 - 1.0

- Erste Version: sechs Blöcke, Online- und Offline-Modus, Regeldatei, entschärfte Ausgabe (defanged), RESULT-Zeile, Verdict mit Handlungstext.
