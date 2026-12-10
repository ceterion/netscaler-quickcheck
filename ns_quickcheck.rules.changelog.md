# ns_quickcheck.rules - Änderungshistorie

Ein Eintrag je Änderung ab dem ersten veröffentlichten Regelstand (2026-10-19), neueste oben; die Entwicklungsphase davor steht am Ende als Vorgeschichte. Oberer Teil: Anlass und Belege (von Bearbeiter oder KI-Vorschlag). Unterer Teil: Test, Verteilung, Bearbeiter (immer vom Bearbeiter). Format und Pflegeprozess: `ns_quickcheck_README.md`, Abschnitt 7.

---

## 2026-12-10b (veroeffentlichter Build 73.66, Stock-Stand "absent", Wortgrenze)

Quelle: Lab-Laeufe vom 10.12.2026 auf der VM ns (14.1-73.58, danach Upgrade auf 14.1-73.66). Kein neues Bulletin; CTX697390 steht unveraendert auf "Initial Publication".

- `RELEASED_14_1="73.66"`: das Upgrade im Lab ergab Build 14.1-73.66, das Bulletin nennt 73.64 als Fix-Stand. Der Report nennt 73.66 als Ziel-Build. Die Release-Notes des Builds sind nicht eingesehen.
- `STOCK_FILE_HASHES`: neue Zeile `netscaler/ns_monuploadd_err.pl::absent::14.1-73.66`. Der Build liefert die Datei nicht mehr aus (`ls`: "No such file or directory", `/netscaler/monuploadd` laeuft). Ab Script 18.28: Datei fehlt = Stock-Stand, Datei existiert = Gelb. Eine Messung; andere Builds und Trains ohne Eintrag.
- CVE-2026-120866 (CTX697305, BGP): Bedingung ohne `\b`, jetzt `.* BGP( |$)`. Die Zeilen der Tabelle laufen im Script durch `echo`; je nach Shell wird `\b` dabei zum Steuerzeichen, das Muster traf in der Test-Shell nie und war auf der Appliance ungetestet. Bedeutung unveraendert.
- Keine neuen CVE-Zeilen, keine neuen Angriffsmuster.

| Variable | Inhalt | Quelle |
|---|---|---|
| `RELEASED_14_1` | 73.66 | Lab-Installation 10.12. |
| `STOCK_FILE_HASHES` | Zeile `absent` fuer 14.1-73.66 | Lab 10.12. |
| `CVE_TABLE` | vier Zeilen 120866: Bedingung umgeschrieben | eigene Pruefung |

**Vorher:** 2026-12-10 | **Nachher:** SHA-256 07f6801dde3692eb40f1d64b82ae28301d22b10e4aff432fc29c2bc4f47643d6
**Test:** runtest Abschnitt 21 (absent, fehlende Datei); Lint gegen `\b` in `CVE_TABLE`; Referenzen neu erzeugt

## 2026-12-10 (CTX697390: 11 CVEs, Fix 14.1-73.64 / 13.1-64.43)

Quelle: Citrix-Bulletin CTX697390 vom 10.12.2026, Direktabruf am 10.12. (Erstellt 12:37, geaendert 12:39, Change Log "Initial Publication"). Das Bulletin nennt keine Ausnutzung, keine Indikatoren und keinen Workaround. Stand 10.12.

- 44 neue Zeilen in `CVE_TABLE`: CVE-2026-141111 bis 141121 fuer 14.1 (73.64), 13.1 (64.43), 14.1-FIPS (73.64) und 13.1-FIPS (37.296).
- 141120 (Core Packet Processing, 8.8) und 141121 (Management-Ebene, 8.7, angemeldetes Konto noetig) mit Bedingung `all`.
- Bedingungen aus "Steps to Determine if a NetScaler Deployment Meets the CVE Preconditions". Fuer 141115 nennt das Bulletin Muster; fuer 141113, 141118 und 141119 Beispielzeilen oder Optionslisten, die Ableitung steht im Zeilentext.
- 141113: `add HA node` gehoert laut Bulletin zu den Bedingungen, ein HA-Paar genuegt.
- 141114: die Authentifizierungsart steht in `/nsconfig/ZebOS.conf`, die das Script nicht liest; geprueft wird nur das Routing-Feature.
- 141118: das Muster des Bulletins trifft jedes Gateway. Wortgrenzen (`\b`) sind als Leerzeichen geschrieben, weil `echo` sie je nach Shell als Steuerzeichen ausgibt.
- Nicht in der Tabelle: 141110 (NetScaler SVM, Authentication Bypass 9.4); das Script laeuft auf der Instanz. Im Kopfkommentar genannt, ebenso CTX697402 (Console), CTX697414 und CTX697419 (SecurAccess-Clients).
- `FIX_*` um Slot D ergaenzt.
- `RELEASED_14_1` leer gesetzt: 73.58 liegt unter dem neuen Fix-Stand und waere sonst das genannte Ziel. Ob der veroeffentlichte Build von 73.64 abweicht, ist nicht geprueft.
- `STOCK_FILE_HASHES` unveraendert: fuer 14.1-73.64 liegt kein gemessener Wert vor, das Script meldet dort INFO "nicht hinterlegt".
- Keine neuen Angriffsmuster.

| Variable | Inhalt | Quelle |
|---|---|---|
| `CVE_TABLE` | 44 Zeilen CTX697390 | Bulletin 10.12. |
| `FIX_14_1`, `FIX_13_1`, `FIX_13_1_FIPS`, `FIX_14_1_FIPS` | Slot D | dito |
| `RELEASED_14_1` | leer | Folge des neuen Fix-Stands |
| `RULES_SOURCE` | CTX697305 nachgetragen, CTX697390 ergaenzt | |

**Vorher:** 2026-11-29 | **Nachher:** SHA-256 85756b2a52a3699a3940bde431f59c475bb6b6802b67e42881ddbb5194321d7d
**Test:** Fixtures auf Build 14.1-73.64 gehoben (27 Stueck); compromised und php2shell zeigen sechs neue offene CVEs (141111, 141115, 141117, 141118, 141120, 141121); Referenzen neu erzeugt

## 2026-11-29 (Quellkommentar)

Kommentar an `RELEASED_14_1` auf die Release-Notes von Citrix als einzige Quelle gekuerzt. Keine Aenderung an Mustern, Bedingungen oder Builds.

**Vorher:** 2026-11-27 | **Nachher:** SHA-256 e1e7830f4eb1c4f7db0e47a795a66521e7195a6bd48b050d9dd12dcc2c8f78c5
**Test:** Referenzen unveraendert

## 2026-11-27 (CTX697305: korrigierte CVE-IDs, CVE_ALIAS)

Quelle: Citrix-Changelog im Bulletin CTX697305 vom 12.11. (Tippfehler in sieben IDs), bestaetigt durch Rescana-Advisory 13.11. (111334 = EPA/EPAS, 111338 = Logging) und die NetScaler-CNA-Records. Keine Ausnutzung, kein KEV-Eintrag, keine IoCs (Citrix-Community-Blog); Stand 27.11.

- CVE-2026-111343 bis 111349 in CVE_TABLE durch 111333 bis 111339 ersetzt (Verschiebung um 10, Bedingungen und Texte unveraendert).
- Neue Variable `CVE_ALIAS` (alt::neu::Datum::Grund) mit den sieben Zeilen; Script hebt alte Codes im Vergleich an und schreibt `aliases` ins JSON; der Collector nutzt dieselbe Tabelle.
- Keine neuen Angriffsmuster: kein Bulletin seit dem 12.11., Citrix veroeffentlicht zu CTX697305 keine Indikatoren; naechster Monatstermin laut heise um den 10.12.

| Variable | Inhalt | Quelle |
|---|---|---|
| `CVE_TABLE` | sieben IDs umbenannt | Bulletin-Changelog 12.11. |
| `CVE_ALIAS` | sieben Alias-Zeilen | dito |

**Vorher:** 2026-11-13 | **Nachher:** SHA-256 6e649c330c8efab5eafdb1486441baa0a3363b02b08e1d1a6f1e467d6a7b83f4
**Test:** Referenzen mit den neuen IDs; Sequenz-Fixture zeigt beim Vergleich keine Umbenennung als neu/weg

## 2026-11-13 (Review 13.11.: NSR-19 bis NSR-22)

Quelle: Recherchebericht 13.11. v1 (Review, kein Patch), Gegenpruefung der CVE-Records bei MITRE und der NetScaler-Console-Advisory-Liste am 13.11.

- **CVE-Identitaeten (NSR-19):** Bulletin und Console-Advisory nennen CVE-2026-111343 bis 111349 fuer NetScaler; bei MITRE sind diese IDs seit 15.10.2026 fuer andere Produkte vergeben (VulnCheck: pig, APITable, trudesk, zentaopms, go-ldap-admin, likeshop, Craftplan). NetScaler-Records mit der Beschreibung aus dem Bulletin existieren u. a. als CVE-2026-111338 und 111339 ("Sensitive authentication material written to a log file", 6.9). Annahme: Nummernfehler im Bulletin. Die Regeldatei behaelt die Bulletin-IDs (das liest der Betreiber); Alias-Zeilen folgen, wenn Citrix korrigiert. 120860 bis 120867: am 13.11. noch kein Record (404).
- **120868 (NSR-20):** Zeilentext auf die Herstellerformulierung "unvorhersehbares oder fehlerhaftes Verhalten oder DoS"; "RCE" war eine Ableitung aus dem CVSS-Vektor.
- **111347 und 111349 (NSR-21):** 111347 prueft jetzt auch `add appfw profile` (Bulletin: "und/oder AppFW"); 111349 um `-XMLValidationAction` und `-signatures` ergaenzt. Bindungspruefung fuer HTTP/2-Profile weiter nicht (Annahme markiert, lieber zu viel melden).
- **111348 (NSR-22):** keine Loeschanweisung mehr; sichern, Aufbewahrung mit dem Incident-Prozess abstimmen, Support-Bundles aus der Zeit als sensibel behandeln, als Einschaetzung gekennzeichnet.
- `RELEASED_14_1`: Quelle (Release-Notes 14.1 Build 73.58) und Bestaetigungen im Kommentar.

| Variable | Inhalt | Quelle |
|---|---|---|
| `CVE_TABLE` | Zeilentexte 120868, 111348; Bedingungen 111347, 111349 | Bulletin CTX697305, MITRE-Records, Review 13.11. |

**Vorher:** 2026-11-12b | **Nachher:** SHA-256 195e1a6f0deefb479af44c7b7fd712e2175f182d27c23bd3668a37e535ba83ba
**Test:** Referenzen unveraendert bis auf die Zeilentexte; Fixture `compromised` (73.41) zeigt die neuen Texte

## 2026-11-12b (Stock-Hash 73.58, veroeffentlichter Build)

| Variable | Inhalt | Quelle |
|---|---|---|
| `STOCK_FILE_HASHES` | `ns_monuploadd_err.pl` fuer 14.1-73.58, Hash wie 73.46/73.49 | Lab ns, Report 12.11. 22:04 |
| `RELEASED_14_1` | `73.58` | Release-Notes 14.1 Build 73.58 (12.11.2026): "Build 14.1-73.57 and later builds address ... CTX697305. This build replaces 14.1-73.49" |

**Vorher:** 2026-11-12 | **Nachher:** SHA-256 e830d4bf97e2dd965c76bbab0d694bd8cd54f9b1460cc2f5dafbb01af30a0bf6
**Test:** Lab ns auf 73.58 (Hash OK); Fixture `clean` zeigt den Ziel-Build nicht (gefixt), Fixture `compromised` (73.41) die Ziel-Build-Zeile mit 73.58 und Fix-Stand 73.57

## 2026-11-12 (CTX697305)

Quelle: Bulletin-Text CTX697305, Betreiber-Kopie vom 12.11. (Seite laedt nur per JavaScript), Klasse (a); Fix-Builds durch eine unabhaengige Zusammenfassung vom 12.11. bestaetigt. Bulletin: "Citrix NetScaler ADC and Citrix NetScaler Gateway 14.1 BEFORE 14.1-73.57", "13.1 BEFORE 13.1-64.39", "FIPS BEFORE 14.1-73.58 FIPS", "FIPS and NDcPP BEFORE 13.1-37.293".

- 28 CVEs als 112 Zeilen in CVE_TABLE; FIX_* Slot C.
- CVE-2026-120868 "all": Packet Processing, keine Vorbedingung im Bulletin.
- Konfigbedingungen aus den Pruefmustern des Bulletins; Annahmen (107408, 111346, 111349, 120866) im Zeilentext.
- Keine Angriffsmuster: Bulletin ohne Indikatoren, keine Ausnutzung bekannt (Stand 12.11.). Research-Lauf nach Veroeffentlichung von Analysen (watchTowr) vorgesehen.
- CVE-2026-111348: forensischer Hinweis (httperror.log vor dem Upgrade).

| Variable | Inhalt | Quelle |
|---|---|---|
| `CVE_TABLE` | 112 Zeilen CTX697305, Bedingungen aus den Pruefmustern des Bulletins | Bulletin-Text (Betreiber-Kopie 12.11.) |
| `FIX_14_1`, `FIX_13_1`, `FIX_14_1_FIPS`, `FIX_13_1_FIPS` | Slot C: 73.57, 64.39, 73.58, 37.293 | Bulletin "Affected Versions" |

**Vorher:** 2026-11-05d | **Nachher:** SHA-256 d07aa76ba6201604a3ea522118e93c7822bd1905d2145350be6fa7b0362035a3
**Test:** alle Fixtures auf 14.1-73.57 (kein Befund aus CTX697305), Fixture `compromised` und `php2shell` auf 73.46 (Rot fuer 120868 und die Gateway-CVEs)

## 2026-11-05d - RULES_VERSION 2026-11-05d

**Anlass:** Betreiber-Gateway 04.11.2026: sechs CSP-Reports der Logon-Seite mit dem Burp-Scanner-Payload fuer OS-Command-Injection im Feld `blocked-uri`; der Quickcheck zeigte sie als Injection-Zeilen mit dem eigenen Gateway-FQDN als "Download-Host".

| Variable | Inhalt | Quelle |
|---|---|---|
| `CSP_REPORT_RE` | `AAA Message <n> 0 : +"CSP Violation: ` | Betreiber-Gateway 14.1-73.49, 04.11.2026 |
| `CSP_REPORT_PATH_RE` | `/cgi/csp-report\|csp[-_]?report` | Standardannahme fuer den Report-Pfad, nicht lab-verifiziert |

**Vorher:** 2026-11-05c | **Nachher:** SHA-256 16e84e91f227cb1eb8fe173de573a04096e3ddae248665a2b995bfe5dc48cb44
**Test:** Fixture `csp` (drei Reports mit Payload, drei POSTs im Access-Log)
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-11-05c - RULES_VERSION 2026-11-05c

**Anlass:** Shell-Aktivitaet war bisher nur ueber die CLI-Auditzeilen (`SHELL shell_command=`) sichtbar; interaktive Shells schreiben nur nach `/var/log/bash.log`.

| Variable | Inhalt | Quelle |
|---|---|---|
| `SHELL_LOG_RE` | `bash[<pid>]: <konto> on <tty> shell_command="` | Lab ns-lab-141, 14.1-73.49, 04.11.2026 |
| `SHELL_SUSPECT_RE` | Download mit URL, `chmod +x`/`7xx`, `base64 -d`, `openssl enc`, `nohup`, Interpreter `-e`, `crontab -`, Loeschen oder Kuerzen unter `/var/log`, Schreiben oder Kopieren nach `/var/netscaler/logon`, `/netscaler/ns_gui`, `/var/vpn`, Start aus `/tmp` oder `/var/tmp`, `nc`/`ncat`/`socat` | Standardmuster, kein Lab-Nachweis |
| `SHELL_OWN_RE` | `ns_quickcheck`, `ns_snapshot`, `ns_collector` | eigene Werkzeuge |

**Vorher:** 2026-11-05b | **Nachher:** SHA-256 d641bbd03066498fa095ea0df5a8ae2ef9f8361cc739d9a6b503f942000573d3
**Test:** Testlog `shell.log` (9 Zeilen, 4 verdaechtig), Fixture `shell`
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-11-05b - RULES_VERSION 2026-11-05b

**Anlass:** Betreiber-Gateway 14.1-73.49 schreibt `SSLVPN LOGIN <n> 0 : Context` mit einem Leerzeichen, das Lab mit zwei; `AAA_OK_RE` traf dort keine Erfolgszeile, dafuer die Diagnosezeile `"AAA LOGIN : X509 cert not found"` und die Anfragezeilen `AAA LOGIN REQ` (seit 17.28 als Erfolg gezaehlt: eine Anfrage nach einem Fehlversuch konnte die Adresse als Nutzer einstufen).

| Variable | Aenderung |
|---|---|
| `AAA_OK_RE` | `0 : +Context` und `0 : +"authenticate user: succeeded`; lose Alternative `AAA LOGIN` entfernt |
| `AAA_FAIL_RE`, `AAA_FACTOR_OK_RE`, `AAA_FACTOR_FAIL_RE` | `0 : +` statt `0 :  ` |

**Vorher:** 2026-11-05 | **Nachher:** SHA-256 7081c81858e051cb27fdfd83235cb832f55e87ca08938e8b7809547e87add8c1
**Test:** Testlog `aaa-ok-formats.log` (beide Formate positiv, `X509`-Zeile negativ)
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-11-05 - RULES_VERSION 2026-11-05

**Anlass:** nFactor-Gateways: Fehlversuche eigener Nutzer nach bestandenem erstem Faktor (OTP) waren von Fremdversuchen nicht unterscheidbar.

| Variable | Inhalt | Quelle |
|---|---|---|
| `AAA_FACTOR_OK_RE` | `AAATM Message <n> 0 :  "(<sitzung>) Authentication succeeded, current factor: <faktor>, for user: ` | Syslog-Export eines Betreibers, 02.11.2026 (Severity DEBUG, `<135>`) |
| `AAA_FACTOR_FAIL_RE` | Gegenstück `Authentication failed, current factor: ...` | abgeleitet aus demselben Format, nicht beobachtet |

Keine Indikatoren geändert. Die Zeilen liegen lokal nur mit `audit logLevel ALL` in `ns.log`; ohne sie meldet das Script bei nFactor-Config eine INFO.

**Vorher:** 2026-10-28e | **Nachher:** SHA-256 61ae3fd02462d20a6c8f510548d624a9c429b269ad2d8893541813085b1929c8
**Test (Bearbeiter):** Testlog `nfactor.log` (6 Faktor-Zeilen, 12 Fehlversuche), Fixture `nfactor`
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-28e - RULES_VERSION 2026-10-28e

**Anlass:** Stock-Hash fuer 14.1-73.49.

| Variable | Änderung | Quelle |
|---|---|---|
| `STOCK_FILE_b8ea6f58168ed41f00829c527790aa22ae5358ccded5ffdfd8dc06542a8c5e4dES` | `netscaler/ns_monuploadd_err.pl` fuer 14.1-73.49: `02b24a99...` (derselbe Wert wie 73.46) | zwei unabhaengige Appliances, Lab nach Upgrade und ein Betreiber-Gateway, 28.10. |

Keine Indikatoren geändert.

**Vorher:** 2026-10-28d | **Nachher:** SHA-256 b8ea6f58168ed41f00829c527790aa22ae5358ccded5ffdfd8dc06542a8c5e4d
**Test (Bearbeiter):** Fixtures grün, Lab-Lauf 73.49 zeigt OK statt INFO
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-28d - RULES_VERSION 2026-10-28d

**Anlass:** Linie "lieber mehr reporten": jeder Hinweis auf einen Prozess, der nicht freiwillig gegangen ist. Formate aus Apache- und FreeBSD-Doku, nicht aus dem Lab; als Standard markiert, Testlog `crash-extra.log`.

| Variable | Inhalt | Quelle |
|---|---|---|
| `HTTPERR_CRASH_RE` | Apache-Worker-Absturz `AH00052: child pid <pid> exit signal <name> (<n>)` im Webserver-Fehlerlog; fuer PHP2Shell die wahrscheinlichste Spur | Apache-Doku (Standard) |
| `KERNEL_MEM_RE` | `swap_pager: out of swap space`, `was killed: out of swap space` | FreeBSD (Standard) |
| `KERNEL_PANIC_RE` | `kernel: panic:`, `Fatal trap <n>`, `kernel trap <n> with interrupts disabled` | FreeBSD (Standard) |

Keine Indikatoren geändert.

**Vorher:** 2026-10-28c | **Nachher:** SHA-256 9f445666a48ad5c990ffef872649002a524e7f486d0b5a196fb784b669561524
**Test (Bearbeiter):** --testlog mit `crash-extra.log`, Fixtures grün
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-28c - RULES_VERSION 2026-10-28c

**Anlass:** Lab 28.10., Zeilen des Pitboss-Prozesses selbst, die nur das alte Muster kannte.

| Variable | Änderung | Quelle |
|---|---|---|
| `PITBOSS_RE` | plus `pitboss[<n>]: proc <proc> (<pid>) SIGNALED` und `EXITED with status 0x<hex>` (0x8b = 128 + Signal 11); dritte Zeilenart desselben Absturzes, liefert das Signal auch ohne Kernel-Zeile | Lab-Zeilen 28.10. (verifiziert) |

Keine Indikatoren geändert. Damit sind alle im Lab beobachteten Pitboss- und Kernel-Zeilen eines nsaaad-Absturzes verankert; die INFO "unbekanntes Format" sollte auf 14.1 nicht mehr erscheinen.

**Vorher:** 2026-10-28b | **Nachher:** SHA-256 6a8fc3882fa3d82ec6bc6737b4922e8699dd10b86e110f9ab704ad9450c5a6b7
**Test (Bearbeiter):** --testlog 63 PASS, Fixture `crash` 4 Ereignisse
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-28b - RULES_VERSION 2026-10-28b

**Anlass:** zwei weitere `kill -SEGV` im Lab (ns-lab-141, 28.10.): drei Zeilenarten, die das Script bisher als "unbekanntes Format" meldete.

| Variable | Änderung | Quelle |
|---|---|---|
| `PITBOSS_RE` | plus `collecting core dump on <proc> (<pid>)` (Beleg zum selben Absturz) und `Adding pitboss watch on (<pid>) for (` (Neustart abgeschlossen, kein Ereignis) | Lab-Zeilen 28.10. (verifiziert) |
| `KERNEL_EXIT_RE` | plus `kernel: Core dump of pid <pid> (<proc>)`; die Zeile nennt das Core-Muster `/var/core/%N-%P`, Cores liegen als Dateien `<proc>-<pid>` | Lab-Zeile 28.10. (verifiziert) |

Keine Indikatoren geändert.

**Vorher:** 2026-10-28 | **Nachher:** SHA-256 48838e67d7afa4a99cf0ad4b623cba7c75adfbd447960636de8a5877436b33a4
**Test (Bearbeiter):** --testlog 63 PASS (pitboss-crash.log um die drei Zeilenarten erweitert), Fixture `crash` mit Core-Datei im Manifest
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-28 - RULES_VERSION 2026-10-28

**Anlass:** CTX697263 am 27.10. aktualisiert ("Updated remediation versions"): Die Fix-Builds für PHP2Shell sind **14.1-73.49, 13.1-64.32, 14.1-FIPS 73.49, 13.1-FIPS/NDcPP 37.286**. Der Regelstand 2026-10-23 hatte 73.41 / 64.28 / 37.282 eingetragen; das waren die Fix-Builds des SAML-Bulletins CTX697191, die der Citrix-Blog in derselben Übersicht nannte, nicht die von CTX697263. Am 23.10. gab es noch keinen Fix-Build für PHP2Shell; jede Appliance unter 73.49 bzw. 64.32 war und ist verwundbar, auch 73.46.

| Typ | Änderung | Quelle |
|---|---|---|
| `CVE_TABLE` (8) | CVE-2026-109618 und 109619: Fix 14.1-73.49, 13.1-64.32, 14.1-FIPS 73.49, 13.1-FIPS 37.286 (NDcPP wie FIPS) | CTX697263, Stand 27.10.2026, Abschnitt "What Customers Should Do" |

Folge für Betreiber: Appliances auf 14.1-73.41 bis 73.46 und 13.1-64.28 bis 64.31 melden ab diesem Regelstand `UPDATE` mit `vuln63=1`; Block 2 zeigt die Management-Adressen ohne DENY-ACL als Gelb. Bis zum Update: Port 80/443 der NSIP und der Management-SNIPs per ACL auf Admin-Netze begrenzen (Citrix-Empfehlung). Der Fehler ist ceterion-intern dokumentiert; die Regeldatei 2026-10-23 und 2026-10-27 sollte nicht mehr verwendet werden.

**Vorher:** 2026-10-27 | **Nachher:** SHA-256 0a74bd585228dab07efa6069c42ee9b847a1d559f576c0519fa7d17b9bbaaabd
**Test (Bearbeiter):** Fixtures und Testlogs grün; `php2shell` (73.37) weiter `FORENSICS_FIRST`
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-27 - RULES_VERSION 2026-10-27

**Anlass:** Selbsttreffer durch `nsprofmon_mgmt.pl` (CPU-Momentaufnahmen mit den Kommandozeilen von grep und perl des Quickcheck) und Verankerung der Crash-Muster an verifizierten Formaten (Lab ns-lab-141, 14.1, `kill -SEGV` auf nsaaad, 27.10.).

| Variable | Änderung | Quelle |
|---|---|---|
| `PITBOSS_RE` | neu: `PITBOSS[0-9]* Message` mit `unexpectedly died`, `Restarting process ... old pid (n)`, `New pid (n) for (proc) restarts (n)`, Eskalation | Lab-Zeilen 27.10. (verifiziert); Eskalationstexte Annahme aus Citrix-Doku, im Kommentar so markiert |
| `KERNEL_EXIT_RE` | neu: `kernel: pid n (proc), jid n, uid n: exited on signal n` | Lab-Zeile 27.10. (verifiziert) |
| `NSAAAD_CRASH_LEGACY_RE` | neu, identisch mit dem bisherigen `NSAAAD_CRASH_RE`; Treffer nur dort ergeben INFO "unbekanntes Format" | bisheriges Muster |
| `NSAAAD_CRASH_RE` | unverändert, nur noch Rückfall für Scripts vor 17.32 | |

Keine Indikatoren geändert.

**Vorher:** 2026-10-23 | **Nachher:** SHA-256 b3097a1f993daeb22dd9a5295a28b749b71afa5767141aecb716e8689da3c394
**Test (Bearbeiter):** --testlog 63 PASS (neu: pitboss-crash.log mit Selbsttreffer-Zeilen), 9 Fixtures grün (neu: crash), Provenance neu
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-23 - RULES_VERSION 2026-10-23

**Anlass:** CTX697263 (22.10.2026): PHP2Shell, CVE-2026-109618 und CVE-2026-109619 im Management-Portal (PHP). Erstquellen: Citrix-Blog "Protecting NetScaler Management Access from PHP CVE-2026-109618 & CVE-2026-109619" (die CTX-Seite ist nur per Browser lesbar), Unit 42 und Zscaler 21.10. zum Mechanismus, Red Hat CVE-Eintrag.

| Typ | Wert | Quelle | Fundstelle |
|---|---|---|---|
| `CVE_TABLE` (8) | CVE-2026-109618 und 109619 für 14.1 (73.41), 13.1 (64.28), 14.1-FIPS (73.41), 13.1-FIPS (37.282); Bedingung `all`, weil das Portal auf der NSIP immer läuft | CTX697263 | Abschnitt "Affected Versions" des Citrix-Blogs |
| `HTTPERR_PHP_ANOMALY_RE` | neu | Hypothese | PHP-Standardmeldungen für Out-of-Memory und Fatal Error (`Allowed memory size`, `Out of memory`, `zend_mm_heap corrupted`, `Maximum execution time`); keine veröffentlichte Signatur, Mechanismus laut Unit 42 (longjmp/OOM) |
| `MGMT_ACL_RE` | neu | CTX697263 | Mitigation: DENY-ACLs auf Port 80/443 der Management-Adressen, Platzhalter `NSIP_PLACEHOLDER` wird vom Script je Adresse ersetzt |

Vorbehalte: Citrix nennt "vor 13.1-64.28", warnt aber, dass die Console 13.1-64.23 fälschlich meldet; bis der CTX-Volltext das klärt, gilt 64.28. 13.1-NDcPP (Fix 37.282) ist als Train nicht vorgesehen, Build 37.x wird als 13.1-FIPS bewertet. Die PHP-Muster sind eine Heuristik mit Schwelle (`PHP_ANOMALY_MIN`), auf gefixtem Build nur INFO.

**Vorher:** 2026-10-22b | **Nachher:** SHA-256 bf0668a97539b4532994b4f8d960797320a5d32f73ac1ff5780daab5c2273c73
**Test (Bearbeiter):** rules-apply 2.4 ok, --testlog 57 PASS (neu: httperror-php.log), 7 Fixtures grün (neu: php2shell), Provenance neu
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-22b - RULES_VERSION 2026-10-22b

**Anlass:** Zscaler ThreatLabz 16.10.2026 (Direktabruf 22.10.), Rest des Artikels nach dem Stand 2026-10-22.

| Typ | Wert | Quelle | Fundstelle |
|---|---|---|---|
| `path` (18) | `Nx_7508.php`, `.pl`, `.html` in `var/vpn/bookmark`, `netscaler/ns_gui/vpn`, `var/netscaler/gui/vpn`, `var/netscaler/logon/LogonPoint`, `var/vpn/theme`, `var/netscaler/gui/admin_ui/apex` | Zscaler ThreatLabz 2026-10-16 | Step 1, dekodierter Base64-Payload (PHP-Webshell, Perl-CGI, Fingerprint-HTML) |
| `ip` (27) | Quelladressen der Exploit-Welle, Tabelle "Potential network indicators" | Zscaler ThreatLabz 2026-10-16 | 28 im Artikel; `82.167.14.7` war bereits über CISA 261399 r1 belegt und bleibt mit dieser Herkunft |

Einschränkung: Die Nummer in `Nx_<nummer>` ist je Angriffsinstanz anders (im Artikel 5936 roh, 7508 dekodiert); exakte Pfade fangen nur die Wiederverwendung desselben Droppers. Muster über die Web-Verzeichnisse (`WEBSHELL_NAME_RE`) kommt mit Script V18. Die `.php`-Varianten fängt bis dahin die generische Prüfung "PHP außerhalb admin_ui" (Rot).

**Vorher:** 2026-10-22 | **Nachher:** SHA-256 0ab860a7ca2269d26148ea29960669eddff20b63e552f1efdd8fddf925dcde48
**Test (Bearbeiter):** rules-apply 2.4 ok, --testlog 54 PASS, Fixtures grün, Provenance neu
**Nachtrag 2026-10-22 (nur Kommentar, gleicher Regelstand):** drei Herkunftskommentare ohne Nennung eines Community-Werkzeugs; Hash oben ist der nach dem Nachtrag
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-22 - RULES_VERSION 2026-10-22

**Anlass:** Zscaler ThreatLabz, "CVE-2026-88771: Inside the Exploitation of a Critical NetScaler RCE Vulnerability" (16.10.2026), und Nachtrag aus CTX697096 (FIPS-Trains).

| Typ | Wert | Quelle | Fundstelle |
|---|---|---|---|
| `path` | `var/kw2s11` | Zscaler ThreatLabz 2026-10-16 | Inline-Variante 2: `fetch -o /var/kw2s11`, Rust-Binary FreeBSD x64 |
| `ip` | `209.141.43.95` | Zscaler ThreatLabz 2026-10-16 | Download-Server, Infrastrukturüberschneidung mit StyleSmuggler (CVE-2026-75650) |
| `CVE_TABLE` | CVE-2026-88772 und CVE-2026-88778 für 13.1-FIPS (37.279) und 14.1-FIPS (73.37) | CTX697096 | Fix-Builds laut Bulletin für alle CVEs des Bulletins; Bedingungen wie bei 14.1 und 13.1 |

Nicht aufgenommen: ein aus dem Base64-Payload abgeleiteter SHA-256 (nicht vom Veröffentlicher genannt; eigener Befund, verbleibt in der Betreiber-Custom). Noch offen aus demselben Artikel: 28 Quell-Adressen der Exploit-Welle, Webshell-Namen `Nx_7508.*` in sechs Pfaden, `INDEX:`-Marker im User-Agent (Script-Thema).

**Vorher:** 2026-10-21d | **Nachher:** SHA-256 db76fb01c775d0d4fd27aae4b163d5b3ddb6157c669268942e1f28c296a48882
**Test (Bearbeiter):** rules-apply 2.4 (Format-2-Lint, Syntax, Präfix) ok, --testlog 54 PASS, Fixtures grün, Provenance neu erzeugt
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-21d - RULES_VERSION 2026-10-21d

**Anlass:** Paarung Fehlserie und Erfolg je Adresse und Konto (Script V17.25). Keine neuen Indikatoren.

| Variable | Art | Inhalt | Beleg |
|---|---|---|---|
| `AAA_OK_RE` | neu | erfolgreiche Gateway-Anmeldung: `AAA LOGIN ... Context`, `SSLVPN LOGIN`, `authenticate user: succeeded` | NetScaler-Audit-Logging (Citrix-Dokumentation) |

**Vorher:** 2026-10-21c | **Nachher:** SHA-256 bc618f91202304b96cd126a1deb2a0a7b7d5addc8126128eee4cc63e88941fc7
**Test (Bearbeiter):** Format-2-Lint ok, --testlog 54 PASS, Fixtures grün
**Nachtrag 2026-10-21 (nur Kommentar, gleicher Regelstand):** Entfernungsnotiz vom 19.10. ohne Parteinamen formuliert; Hash oben ist der nach dem Nachtrag
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-21c - RULES_VERSION 2026-10-21c

**Anlass:** Gateway-Anmeldefehler (Script V17.22). Keine neuen Indikatoren.

| Variable | Art | Inhalt | Beleg |
|---|---|---|---|
| `AAA_FAIL_RE` | neu | `AAA LOGIN_FAILED`, `authenticate user: failed`, `SSLVPN LOGIN_FAILED` | NetScaler-Audit-Logging (Citrix-Dokumentation) |

**Vorher:** 2026-10-21b | **Nachher:** SHA-256 368bfd76c4428d47ef51f6923ba9b15435d6832398236980f740ba0358d41394
**Test (Bearbeiter):** Format-2-Lint ok, --testlog 51 PASS (neu: aaa-fail.log), Fixtures grün
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-21b - RULES_VERSION 2026-10-21b

**Anlass:** Weitere Logs des Scripts (V17.19): Webserver-Fehlerlog, Management-Zugriffe, Anmeldungen. Keine neuen Indikatoren.

| Variable | Art | Inhalt | Beleg |
|---|---|---|---|
| `HTTPERR_EXEC_RE` | neu | Interpreter-Fehler: PHP Parse/Fatal/Warning, Premature end, script not found | Apache-Standardmeldungen |
| `HTTPERR_PROBE_RE` | neu | "File does not exist" fuer Webshell-Namen (.ctxs*, .local_journal, .slap*, .nsmon, .ux), PHP-Varianten, Scanner-Pfade; Lab-Lauf 21.10.: Sondierung von .ctxs.receiver in allen Theme-Ordnern | Webshell-Namen aus CTX697096, Unit 42 30.09., LevelBlue 02.10., CISA 261399 r1 |
| `AUTH_LOGIN_RE`, `AUTH_FAIL_RE` | neu | sshd Accepted/Failed/Invalid user, Konsolen-Login | OpenSSH- und FreeBSD-Standardmeldungen |
| `MGMT_PATH_RE` | neu | Requests auf /nitro/v1/, /menu/, /admin_ui/, /rapi/ | NetScaler-Dokumentation NITRO und GUI |

**Vorher:** 2026-10-20 | **Nachher:** SHA-256 525e16a9a266834cec12a245c68b79f695eb1615a8a98e87be41af7d01db4a9e
**Test (Bearbeiter):** Format-2-Lint ok, --testlog 49 PASS (neu: httperror.log, auth.log, httpaccess-mgmt.log), Fixtures grün
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-20 - RULES_VERSION 2026-10-20

**Anlass:** Übergabe aus dem Collector-Chat (20.10.): Dublette `path netscaler/ns_gui/vpn/c88771.json` (zweimal, Sygnia) erzeugte einen doppelten Rotbefund. Zeile entfernt; `rules-apply.sh` und `release.sh` prüfen Dubletten (typ plus wert) seit 2.2 beziehungsweise mit dem Format-2-Lint. 111 IOC-Zeilen. Zusätzlich Kommentare und RULES_SOURCE bereinigt: nur noch Erstautoren als Datenquellen; generische Techniken auf GTIG und CISA verwiesen.
**Nachher:** SHA-256 4138048f1c3d098d7c2b186ea2c66de702062e7945b4acd087d24a9f9c5a085b
**Test (Bearbeiter):** Format-2-Lint ok, --testlog 31 PASS (neu: ip-boundary.log, ip-substring.log für Script-V17), Fixtures grün mit RESULT-Feldern
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-19 (Format 2) - RULES_VERSION 2026-10-19

**Anlass:** Umstellung auf Format 2 (Script V16): jede Indikator-Zeile trägt Quelle, Datum, Klasse und Fundstelle. Inhalt wie 2026-10-19 Format 1 nach der Bereinigung; dazu Zuordnung je Wert aus Changelog und Script-Kommentaren. 203 Zeilen (118 ip, 19 dom, 24 hash, 42 path); 89 Zeilen PRUEFEN (Primärfundstelle noch nicht verifiziert, inaktiv), 2 ENTFERNEN (v5v.in, 72.5.65.111; keine Primärquelle). Aktiv: 57 ip, 12 dom, 21 hash, 22 path. Testlog-Erwartung `ATTACKER_DOM_RE` auf 1 gesetzt (die Testzeilen nutzen gs.thc.org und v5v.in).
**Nachher:** SHA-256 c8c9dd55272157c92afd4a3159a244fcd9e6cada29070bbaf40c54cfe2387a20
**Test (Bearbeiter):** sh -n ok, release.sh IOC-Prüfung ok, --testlog 29 PASS, Fixtures grün
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

## 2026-10-19 - RULES_VERSION 2026-10-19

**Anlass:** Hinweis eines Rechteinhabers (19.10.): Einzelne Indikatorblöcke in einem Community-Checker stammen von Dritten, die sie nur für dieses Werkzeug freigegeben haben. Die Übernahme der Listen am 15.10. (Stand 2026-10-15d) erfolgte auf Basis der MIT-Lizenz des Repos; ceterion verwendet keine Daten, deren Herkunft Dritte beanstanden, unabhängig von der Lizenzlage. Seitdem gilt: Fundstelle beim Erstautor je Wert (Format 2 ab 2026-10-19).
**Entfernt:** alle Werte, die ausschließlich über die betreffenden Blöcke vorlagen (Script-Kommentare als Zuordnung): 35 Adressen aus `ATTACKER_IP_RE`, die gesamte `SCANNER_IP_RE` (93 Adressen) und 18 Hashes aus `PAYLOAD_HASHES`. 18 Werte aus diesen Blöcken sind unabhängig belegt (Unit 42 30.09./01.10., CISA 261399 r1, eigene Primärquellen) und bleiben mit dieser Herkunft.
**Vorher:** 2026-10-16b | **Nachher:** SHA-256 6611ff2010357751b22b5b2a26b3dd57df525be2faac13bf8a832256dfc5c5cf
**Archivierte Regelstände 2026-10-15d bis 2026-10-16b** in `docs/testdata/` gelöscht, weil sie die Daten enthielten; die Präfix-Prüfung läuft ab jetzt gegen 2026-10-19. `docs/checker-diff.sh` und WORKFLOW Schritt 6b entfernt: Der Checker ist Referenz, nicht Datenquelle.
**Test (Bearbeiter):** sh -n ok, --testlog 29 PASS, Fixtures grün
**Bearbeiter:** ceterion AG, Jens Miltenberger

---

---

## Vorgeschichte (Regelstände 2026-10-09 bis 2026-10-16b, nicht mehr verteilt)

Die Regeldatei entstand ab dem 2026-10-09 aus den Citrix-Bulletins CTX697096, CTX697174 und CTX697191, CERT-EU, Mandiant/GTIG, watchTowr, Unit 42, LevelBlue, Sygnia, SOCRadar und der CISA-Regel 261399 (r1). Vom 2026-10-15 bis 2026-10-19 enthielt sie zusätzlich Indikatorlisten aus einem Community-Checker; nach dem Hinweis seines Autors, dass einzelne Blöcke von Dritten nur für dieses Werkzeug freigegeben waren, wurden alle Werte entfernt, die ausschließlich darüber vorlagen (Eintrag 2026-10-19). Seitdem trägt jede Indikatorzeile Quelle, Veröffentlichungsdatum und Fundstelle beim Erstautor (Format 2), und Zusammenstellungen Dritter gelten als Verweis, nicht als Quelle. Die vollständige Entwicklungshistorie dieser Regelstände liegt bei ceterion vor.
