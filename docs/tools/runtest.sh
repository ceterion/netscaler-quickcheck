#!/bin/sh
# runtest.sh: prueft Laufsperre und Tagesarchive (18.17) offline gegen die Fixture clean, dazu Injection-Quelle, Anonymisierer, Hostnamen, Sperrlisten, HTML-Report, Adresslisten, Simple ACLs, Sperrzeit, Service-Konten und Laufvergleich (18.18 bis 18.25).
# Aufruf aus dem Repo-Wurzelverzeichnis: sh docs/tools/runtest.sh ; Exit 0 = alle Pruefungen bestanden.
REPO=$(cd "$(dirname "$0")/../.." && pwd); T=$(mktemp -d); FAIL=0
cp "$REPO/ns_quickcheck.rules" "$T/r"; chmod 600 "$T/r"
FX="$REPO/docs/testdata/fixtures/clean"
ok()  { echo "runtest: ok   $1"; }
bad() { echo "runtest: FAIL $1" >&2; FAIL=1; }
run() { _o="$1"; shift; sh "$REPO/ns_quickcheck.sh" --from "$FX" --rules "$T/r" --hours 72 --out "$_o" "$@" > "$T/out" 2> "$T/err"; }

# 1 normaler Lauf: Sperre danach weg
mkdir "$T/o1"; run "$T/o1/ns_quickcheck_gw-01_20261201_100000.txt"
[ ! -e "$T/o1/ns_quickcheck.lock" ] && [ -s "$T/o1/ns_quickcheck_gw-01_20261201_100000.json" ] && ok "Sperre nach normalem Lauf entfernt" || bad "Sperre nach normalem Lauf"

# 2 aktive Sperre: Exit 4, kein Report, Sperre unberuehrt
mkdir -p "$T/o2/ns_quickcheck.lock"; sleep 120 & SP=$!
echo "$SP" > "$T/o2/ns_quickcheck.lock/pid"; echo "2026-12-01 09:59:00" > "$T/o2/ns_quickcheck.lock/since"
run "$T/o2/ns_quickcheck_gw-01_20261201_100000.txt"; RC=$?
N=$(ls "$T/o2" | grep -vc '^ns_quickcheck.lock$')
[ "$RC" -eq 4 ] && [ "$N" -eq 0 ] && [ "$(cat "$T/o2/ns_quickcheck.lock/pid")" = "$SP" ] && [ -s "$T/err" ] && ok "aktive Sperre: Exit 4, kein Report" || bad "aktive Sperre (rc=$RC, dateien=$N)"
kill "$SP" 2>/dev/null

# 3 verwaiste Sperre: uebernommen, INFO im Report, danach weg
mkdir -p "$T/o3/ns_quickcheck.lock"; echo 999999 > "$T/o3/ns_quickcheck.lock/pid"
perl -e 'utime(time-600, time-600, $ARGV[0])' "$T/o3/ns_quickcheck.lock"
run "$T/o3/ns_quickcheck_gw-01_20261201_100000.txt"; RC=$?
[ "$RC" -ne 4 ] && grep -q 'PID 999999' "$T/o3/ns_quickcheck_gw-01_20261201_100000.txt" && [ ! -e "$T/o3/ns_quickcheck.lock" ] && ok "verwaiste Sperre uebernommen" || bad "verwaiste Sperre (rc=$RC)"

# 4 Sperre im Entstehen (ohne pid, frisch): Exit 4
mkdir -p "$T/o4/ns_quickcheck.lock"; run "$T/o4/ns_quickcheck_gw-01_20261201_100000.txt"; RC=$?
[ "$RC" -eq 4 ] && ok "frische Sperre ohne pid: Exit 4" || bad "frische Sperre ohne pid (rc=$RC)"

# 5 --no-out sperrt nicht, auch wenn im Arbeitsverzeichnis eine Sperre liegt
sh "$REPO/ns_quickcheck.sh" --from "$FX" --rules "$T/r" --hours 72 --no-out > /dev/null 2>&1; RC=$?
[ "$RC" -ne 4 ] && [ "$RC" -ne 3 ] && ok "--no-out ohne Sperre" || bad "--no-out (rc=$RC)"

# 6 Tagesarchive: fuenf Tage, Grenze 48 h vor 2026-12-03 10:00 -> 28., 29., 30.11. gepackt, 01. bis 03.12. offen
A="$T/rep"; mkdir "$A"; printf 'REPORT_ARCHIVE=day\nREPORT_UNPACKED_HOURS=48\n' > "$T/qc.conf"; chmod 600 "$T/qc.conf"
for d in 20261128 20261129 20261130 20261201 20261202; do for h in 080000 090000; do
  for x in .txt .json _ips.tsv _accounts.tsv _logons.tsv; do echo "lauf $d $h" > "$A/ns_quickcheck_gw-01_${d}_${h}${x}"; done
  for x in _anon.txt _anon.json _ips_anon.tsv; do echo "anon $d $h" > "$A/ns_quickcheck_gw-09_${d}_${h}${x}"; done
done; done
echo cum > "$A/ns_quickcheck_observed_accounts.tsv"; echo alt > "$A/ns_quickcheck_gw-01_20261129.tar.gz"
echo kb > "$A/ki_bundle_gw-01_20261128_080000.txt"; ln -s "$T/r" "$A/ns_quickcheck_gw-01_20261128_100000.txt"
NOWE=$(perl -MTime::Local -e 'print timelocal(0,0,10,3,11,2026)')
QC_NOW=$NOWE run "$A/ns_quickcheck_gw-01_20261203_100000.txt" --conf "$T/qc.conf"
c() { tar -tzf "$1" 2>/dev/null | grep -c .; }
[ "$(c "$A/ns_quickcheck_gw-01_20261128.tar.gz")" -eq 16 ] && [ "$(c "$A/ns_quickcheck_gw-01_20261129_2.tar.gz")" -eq 16 ] && [ "$(c "$A/ns_quickcheck_gw-01_20261130.tar.gz")" -eq 16 ] && ok "drei Tagesarchive mit je 16 Dateien, vorhandenes Archiv nicht ueberschrieben" || bad "Tagesarchive Inhalt"
[ "$(cat "$A/ns_quickcheck_gw-01_20261129.tar.gz")" = alt ] && ok "vorhandenes Archiv unveraendert" || bad "vorhandenes Archiv veraendert"
[ "$(ls "$A" | grep -c '^ns_quickcheck_.*_2026112[890]_[0-9][0-9][0-9][0-9][0-9][0-9][._]')" -eq 1 ] && [ -L "$A/ns_quickcheck_gw-01_20261128_100000.txt" ] && ok "Originale der gepackten Tage geloescht, Symlink unberuehrt" || bad "Originale der gepackten Tage"
[ "$(ls "$A" | grep -c '^ns_quickcheck_.*_2026120[12]_0[89]0000[._]')" -eq 32 ] && ok "Tage innerhalb der Frist offen" || bad "Tage innerhalb der Frist"
[ -f "$A/ns_quickcheck_observed_accounts.tsv" ] && [ -f "$A/ki_bundle_gw-01_20261128_080000.txt" ] && [ -s "$A/ns_quickcheck_gw-01_20261203_100000.json" ] && ok "kumulierte Liste, fremde Datei und juengster Lauf offen" || bad "kumulierte Liste oder juengster Lauf"
[ "$(tar -xzOf "$A/ns_quickcheck_gw-01_20261130.tar.gz" ns_quickcheck_gw-01_20261130_090000.json 2>/dev/null)" = "lauf 20261130 090000" ] && ok "Archivinhalt lesbar" || bad "Archivinhalt"
[ "$(perl -e '@s=stat($ARGV[0]); printf "%o", $s[2] & 0777' "$A/ns_quickcheck_gw-01_20261130.tar.gz")" = 600 ] && ok "Archivrechte 600" || bad "Archivrechte"
NA=$(ls "$A" | grep -c 'tar.gz'); QC_NOW=$((NOWE + 3600)) run "$A/ns_quickcheck_gw-01_20261203_110000.txt" --conf "$T/qc.conf"
[ "$(ls "$A" | grep -c 'tar.gz')" -eq "$NA" ] && ! grep -qa 'Archiviert' "$T/out" && ok "zweiter Lauf archiviert nichts erneut" || bad "zweiter Lauf"

# 7 ohne REPORT_ARCHIVE bleibt alles offen
B="$T/rep2"; mkdir "$B"; echo x > "$B/ns_quickcheck_gw-01_20261101_080000.txt"
QC_NOW=$NOWE run "$B/ns_quickcheck_gw-01_20261203_100000.txt"
[ -f "$B/ns_quickcheck_gw-01_20261101_080000.txt" ] && [ "$(ls "$B" | grep -c 'tar.gz')" -eq 0 ] && ok "Vorgabe: keine Archivierung" || bad "Vorgabe archiviert"

# 8 Injection-Quelle aus den Befundzeilen (18.18): Adresse aus dem Feld Client_ip, gefaelschtes zweites Feld zaehlt nicht
I="$T/inj"; mkdir "$I"
sh "$REPO/ns_quickcheck.sh" --from "$REPO/docs/testdata/fixtures/inj-inline" --rules "$T/r" --hours 1000000 --out "$I/ns_quickcheck_gw-01_20261006_190000.txt" > "$T/out" 2> "$T/err"
grep -q '^injection_source	203.0.113.77	' "$I/ns_quickcheck_gw-01_20261006_190000_ips.tsv" && grep -qa '203.0.113.77 (aus den Befundzeilen' "$I/ns_quickcheck_gw-01_20261006_190000.txt" && ok "Injection-Quelle aus den Befundzeilen in Report und Adressliste" || bad "Injection-Quelle aus den Befundzeilen"
grep -v '^#' "$I/ns_quickcheck_gw-01_20261006_190000_ips.tsv" | grep -q '198.51.100.200' && bad "vorgeschobene Adresse steht in der Adressliste" || ok "Zeile mit zwei Client_ip-Feldern zaehlt nicht"

# 9 Anonymisierer (18.18, 18.19): Betreiber-Domain in jeder Schreibweise, auch wenn sie in der Tabelle als Objektname steht;
#   Hosts, die nicht in der Config stehen; Konten in UPN-Form mit Subdomain
AN=$(ls "$I"/*_anon.txt 2>/dev/null | head -1); AJ=$(ls "$I"/*_anon.json 2>/dev/null | head -1); AI=$(ls "$I"/*_ips_anon.tsv 2>/dev/null | head -1)
OR="$I/ns_quickcheck_gw-01_20261006_190000.txt"
[ -n "$AN" ] && [ "$(grep -aci 'firma-nord' "$OR")" -gt 0 ] && [ "$(grep -aciE 'firma[._-]nord' "$AN")" -eq 0 ] && [ "$(grep -aciE 'firma[._-]nord' "$AJ")" -eq 0 ] && [ "$(grep -aciE 'firma[._-]nord' "$AI")" -eq 0 ] && ok "anon-Report, anon-JSON und anon-Adressliste ohne Betreiber-Domain in jeder Schreibweise" || bad "Betreiber-Domain in einer anon-Datei"
[ "$(grep -ac '/var/tmp/marker_' "$AN")" -eq "$(grep -ac '/var/tmp/marker_' "$OR")" ] && grep -qa 'marker_portal_' "$AN" && grep -qa 'marker_login-' "$AN" && ok "Marker bleiben als Angreifer-Wert stehen, nur der Zielname ist ersetzt, Trenner erhalten" || bad "Marker im anon-Report"
[ "$(grep -aciE 'lager-sued|extern[.]' "$OR")" -gt 0 ] && [ "$(grep -aciE 'lager-sued|extern[.]' "$AN")" -eq 0 ] && [ "$(grep -aciE 'meier[.]j|koch[.]b' "$AN")" -eq 0 ] && [ "$(grep -aciE 'meier[.]j|koch[.]b|lager-sued' "$AJ")" -eq 0 ] && ok "Konten in UPN-Form: weder Kontoteil noch Subdomain im anon-Report und anon-JSON" || bad "UPN-Konto im anon-Report"
grep -q '^reg	firma-nord.example	exdom' "$(dirname "$T/r")/ns_quickcheck.anon.gw-01.map" 2>/dev/null && ok "Betreiber-Domain als eigene Art in der Zuordnungstabelle" || bad "Art reg fehlt in der Zuordnungstabelle"
grep -qa '198.51.100.200' "$AN" && ok "Angreifer-Werte bleiben im anon-Report lesbar" || bad "Angreifer-Wert im anon-Report veraendert"

# 10 Eigene und fremde Hostnamen (18.20): Namen aus Logzeilen sind Absender-Werte; eigen ist nur, was in der Config steht
#    oder unter einer eigenen Domain liegt. Die Tabelle traegt Alteintraege fuer eine fremde Domain (wie nach 18.19).
FX2="$REPO/docs/testdata/fixtures/foreign-host"
for V in a b; do mkdir "$T/h$V"; cp "$REPO/ns_quickcheck.rules" "$T/h$V/r"; chmod 600 "$T/h$V/r"
  printf 'host\twww.rezepte-portal.example\tgw-01\ndom\trezepte-portal.example\texample1.net\nreg\trezepte-portal.example\texdom1.net\n' > "$T/h$V/ns_quickcheck.anon.gw-01.map"; chmod 600 "$T/h$V/ns_quickcheck.anon.gw-01.map"; done
printf 'OWN_DOMAINS="Firma-Sued.example, de co.uk 192.0.2.1"\n' > "$T/hb/qc.conf"; chmod 600 "$T/hb/qc.conf"
sh "$REPO/ns_quickcheck.sh" --from "$FX2" --rules "$T/ha/r" --hours 1000000 --out "$T/ha/rep.txt" > /dev/null 2>&1
sh "$REPO/ns_quickcheck.sh" --from "$FX2" --rules "$T/hb/r" --conf "$T/hb/qc.conf" --hours 1000000 --out "$T/hb/rep.txt" > /dev/null 2>&1
AA=$(ls "$T/ha"/*_anon.txt | head -1); AB=$(ls "$T/hb"/*_anon.txt | head -1)
# ohne OWN_DOMAINS
grep -qa 'nicht einzuordnen' "$T/ha/rep.txt" && grep -qa 'www.rezepte-portal.example  Responder  3 Zeile(n)  Quelle: 203.0.113.61,203.0.113.62' "$T/ha/rep.txt" && grep -qa 'tracking-hub.example  CSP-Report  2 Zeile(n)' "$T/ha/rep.txt" && ok "ohne OWN_DOMAINS: INFO nennt Namen, Zeilenart, Anzahl und Quelladresse" || bad "INFO ohne OWN_DOMAINS"
[ "$(grep -ac 'www.rezepte-portal.example' "$AA")" -eq 0 ] && [ "$(grep -ac 'vpn.firma-sued.example' "$AA")" -eq 0 ] && ok "ohne OWN_DOMAINS: einzelner Name bleibt im anon-Report maskiert" || bad "einzelner Name ohne OWN_DOMAINS lesbar"
grep -qa 'shop.rezepte-portal.example' "$AA" && ok "keine Domain-Regel aus einem Absender-Wert, Alteintraege der Tabelle wirken nicht" || bad "Domain-Regel aus Absender-Wert aktiv"
grep -qa 'gsocket.io  Responder  1 Zeile(n)  Quelle: 203.0.113.65  (in Regeldatei)' "$T/ha/rep.txt" && grep -qa 'gsocket.io' "$AA" && ok "Wert der Angreifer-Listen wird gekennzeichnet und nie maskiert" || bad "Angreifer-Domain maskiert oder nicht gekennzeichnet"
[ "$(grep -aciE 'firma[._-]nord' "$AA")" -eq 0 ] && grep -q '^reg	firma-nord.example	' "$T/ha/ns_quickcheck.anon.gw-01.map" && ok "eigene Domain aus der Config: maskiert, auch fuer einen Host, der nur in einer Logzeile steht" || bad "eigene Domain aus der Config"
# mit OWN_DOMAINS
grep -qa 'OWN_DOMAINS: 1 eigene Domain' "$T/hb/rep.txt" && grep -qa 'nicht uebernommen: de co.uk 192.0.2.1' "$T/hb/rep.txt" && ok "OWN_DOMAINS: gueltiger Eintrag uebernommen, Endung und Adresse abgelehnt" || bad "Pruefung von OWN_DOMAINS"
grep -qa '3 fremde(r) Hostname' "$T/hb/rep.txt" && ! grep -a -A6 'fremde(r) Hostname' "$T/hb/rep.txt" | grep -qa 'firma-sued' && ok "mit OWN_DOMAINS: Name unter der eigenen Domain gilt nicht als fremd" || bad "INFO mit OWN_DOMAINS"
[ "$(grep -aciE 'firma[._-]sued' "$AB")" -eq 0 ] && [ "$(grep -ac 'www.rezepte-portal.example' "$AB")" -gt 0 ] && [ "$(grep -ac 'tracking-hub.example' "$AB")" -gt 0 ] && ok "mit OWN_DOMAINS: eigene Domain maskiert, fremde Namen im anon-Report lesbar" || bad "anon-Report mit OWN_DOMAINS"
printf 'login.firma-sued.example und mail_firma-sued_example und www.rezepte-portal.example\n' > "$T/hb/in.txt"
[ "$( cd "$T/hb" && sh "$REPO/ns_quickcheck.sh" --from "$FX2" --rules "$T/hb/r" --conf "$T/hb/qc.conf" --anon "$T/hb/in.txt" 2>/dev/null | grep -c 'exdom[0-9]*.net und mail_exdom[0-9]*_net und www.rezepte-portal.example')" -eq 1 ] && ok "--anon <datei> beachtet OWN_DOMAINS" || bad "--anon <datei> mit OWN_DOMAINS"

# 11 Sperre greift nicht (18.21): gesperrte Adresse nach dem Sperrdatum ist Rot, am Sperrtag und ohne Datum Gelb;
#    Quellen Access-Log, AAA und SSH; bei Adressen in beiden Listen gilt die Sperrliste; Eintraege ohne Datum als WARN und Gelb.
FX3="$REPO/docs/testdata/fixtures/blocked-leak"; mkdir "$T/b1"; cp "$REPO/ns_quickcheck.rules" "$T/b1/r"; chmod 600 "$T/b1/r"; cp "$FX3/ns_quickcheck.blocked_ips" "$T/b1/b"; chmod 600 "$T/b1/b"
sh "$REPO/ns_quickcheck.sh" --from "$FX3" --rules "$T/b1/r" --blocked "$T/b1/b" --hours 1000000 --out "$T/b1/rep.txt" > /dev/null 2>&1; B1=$?
grep -qa 'Sperre greift nicht: 2 gesperrte Adresse' "$T/b1/rep.txt" && grep -qa '"code": "BLOCK_LEAK_RED"' "$T/b1/rep.json" && grep -qa ' red=1 ' "$T/b1/rep.txt" && ok "Adresse nach dem Sperrdatum: roter Befund mit eigenem Code" || bad "roter Befund Sperre greift nicht"
grep -qa '203.0.113.77     Sperre ab 2026-10-01' "$T/b1/rep.txt" && ok "Adresse aus einem gesperrten Netz wird erkannt" || bad "Netz in der Sperrliste"
grep -qa '198.51.100.46    Sperre ab 2026-10-21.*am Sperrtag' "$T/b1/rep.txt" && ! grep -a -A3 'Sperre greift nicht: ' "$T/b1/rep.txt" | grep -qa '198.51.100.46' && ok "Ereignis nur am Sperrtag ist Gelb, nicht Rot" || bad "Sperrtag"
grep -qa '198.51.100.47    gesperrt ohne Datum' "$T/b1/rep.txt" && grep -qa '198.51.100.49    ACL der Appliance' "$T/b1/rep.txt" && ok "Adressen ohne Sperrdatum und ACL aus ns.conf werden dargestellt (Gelb)" || bad "Adressen ohne Datum"
! grep -a -A12 'Sperre greift nicht: ' "$T/b1/rep.txt" | grep -qa '198.51.100.44\|198.51.100.60' && ok "Ereignisse nur vor dem Sperrdatum und nie gesehene Adressen: kein Befund" || bad "Adresse vor dem Sperrdatum gemeldet"
grep -qa 'WARN.*2 Eintrag/Eintraege ohne Sperrdatum (Zeile(n) 5 6)' "$T/b1/rep.txt" && grep -qa '"code": "BLOCK_NODATE_YEL"' "$T/b1/rep.json" && ok "Eintraege ohne Datum: WARN im Kopf mit Zeilennummern und gelber Befund" || bad "WARN oder Gelb fuer Eintraege ohne Datum"
[ "$B1" -eq 1 ] && grep -qa '^ACTION: INVESTIGATE' "$T/b1/rep.txt" && grep -qa '^HINWEIS: Gesperrte Adressen erreichen' "$T/b1/rep.txt" && ok "ACTION INVESTIGATE mit Hinweiszeile, Exit 1, kein Abbruch" || bad "ACTION bei Sperre greift nicht"
[ "$(grep -ac 'INC-' "$(ls "$T/b1"/*_anon.txt | head -1)")" -eq 0 ] && grep -qa 'Sperre greift nicht' "$(ls "$T/b1"/*_anon.txt | head -1)" && ok "anon-Report: Befund vorhanden, Bemerkungen der Sperrliste entfernt" || bad "Bemerkung im anon-Report"
# AAA und SSH als Quelle, Adresse in beiden Listen
mkdir "$T/b2"; cp -r "$REPO/docs/testdata/fixtures/accounts-count" "$T/b2/fx"; cp "$REPO/docs/testdata/fixtures/shell/var/log/auth.log" "$T/b2/fx/var/log/auth.log"; cp "$REPO/ns_quickcheck.rules" "$T/b2/r"; chmod 600 "$T/b2/r"
printf '203.0.113.70 ; 2026-01-01 ; aaa\n203.0.113.71 ; 2026-01-01 ; vertraut\n203.0.113.88 ; 2026-01-02 ; ssh\n' > "$T/b2/b"; printf '203.0.113.71 ; ; Test\n' > "$T/b2/t"; chmod 600 "$T/b2/b" "$T/b2/t"
sh "$REPO/ns_quickcheck.sh" --from "$T/b2/fx" --rules "$T/b2/r" --blocked "$T/b2/b" --trusted "$T/b2/t" --hours 1000000 --out "$T/b2/rep.txt" > /dev/null 2>&1
grep -qa '203.0.113.70     Sperre ab 2026-01-01.*AAA-Fehlversuch' "$T/b2/rep.txt" && grep -qa '203.0.113.88     Sperre ab 2026-01-02.*SSH-Zeile' "$T/b2/rep.txt" && ok "AAA-Ereignisse und SSH-Zeilen zaehlen als Auftreten" || bad "AAA oder SSH als Quelle"
grep -a -A6 'Sperre greift nicht: ' "$T/b2/rep.txt" | grep -qa '203.0.113.71' && grep -qa '203.0.113.71 steht in trusted_ips und in der Sperrliste' "$T/b2/rep.txt" && ok "Adresse in Vertrauens- und Sperrliste: die Sperrliste gilt, der Befund nennt sie" || bad "Adresse in beiden Listen"
# Sperrliste ohne Maengel und ohne Auftreten: kein neuer Befund
mkdir "$T/b3"; cp "$REPO/ns_quickcheck.rules" "$T/b3/r"; chmod 600 "$T/b3/r"; printf '198.51.100.60 ; 2026-10-01 ; nie gesehen\n' > "$T/b3/b"; chmod 600 "$T/b3/b"
sh "$REPO/ns_quickcheck.sh" --from "$FX" --rules "$T/b3/r" --blocked "$T/b3/b" --hours 72 --out "$T/b3/rep.txt" > /dev/null 2>&1
! grep -qa 'Sperre greift nicht\|ohne Sperrdatum\|nicht entscheidbar' "$T/b3/rep.txt" && ok "saubere Sperrliste ohne Auftreten: kein Befund, keine WARN-Zeile" || bad "Befund trotz sauberer Sperrliste"

# 12 Kategorie blocked_leak (18.22): die rote Gruppe steht in Laufliste und kumulierter Liste, nicht in der Share-Datei
grep -q '^blocked_leak	198.51.100.45	2	2 Request(s)	.*|2026-10-15|' "$T/b1/rep_ips.tsv" && grep -q '^blocked_leak	203.0.113.77	' "$T/b1/rep_ips.tsv" && ok "blocked_leak in der Laufliste, mit Anzahl, Art und Sperrdatum" || bad "blocked_leak in der Laufliste"
! grep -q '^blocked_leak	198.51.100.4[6789]	' "$T/b1/rep_ips.tsv" && ok "Sperrtag und Eintraege ohne Datum stehen nicht als blocked_leak in der Liste" || bad "gelbe Gruppe als blocked_leak gelistet"
grep -q '^blocked_leak	198.51.100.45	' "$T/b1/ns_quickcheck_observed_ips.tsv" && [ "$(grep -c blocked_leak "$(ls "$T/b1"/*_share.tsv | head -1)")" -eq 0 ] && ok "blocked_leak in der kumulierten Liste, nicht in der Share-Datei" || bad "blocked_leak kumuliert oder Share-Datei"
grep -q '^trusted_blocked_leak	203.0.113.71	' "$T/b2/rep_ips.tsv" && ! grep -q '^blocked_leak	203.0.113.71	' "$T/b2/rep_ips.tsv" && ok "Adresse der Vertrauensliste heisst trusted_blocked_leak" || bad "trusted_blocked_leak"

# 13 HTML-Report (18.22): aus dem Text-Report erzeugt; Text von Absendern wird maskiert, kein Script, kein Link aus Reportwerten
[ "$(ls "$T/b1" | grep -c '\.html$')" -eq 0 ] && ok "ohne REPORT_HTML entsteht keine HTML-Datei" || bad "HTML-Datei ohne Schalter"
mkdir "$T/w1"; cp "$REPO/ns_quickcheck.rules" "$T/w1/r"; chmod 600 "$T/w1/r"; printf 'REPORT_HTML=1\n' > "$T/w1/c"; chmod 600 "$T/w1/c"
sh "$REPO/ns_quickcheck.sh" --from "$REPO/docs/testdata/fixtures/inj-percent" --rules "$T/w1/r" --conf "$T/w1/c" --hours 1000000 --out "$T/w1/rep.txt" > "$T/w1/out" 2>&1
WH="$T/w1/rep.html"; WA=$(ls "$T/w1"/*_anon.html 2>/dev/null | head -1)
[ -s "$WH" ] && [ -s "$WA" ] && [ "$(perl -e '@s=stat($ARGV[0]); printf "%o", $s[2] & 0777' "$WH")" = 600 ] && grep -q '^HTML: ' "$T/w1/out" && ok "REPORT_HTML=1: HTML-Report und anon-Fassung, Rechte 600, in der Fusszeile genannt" || bad "HTML-Report im Lauf"
[ "$(grep -c 'class="f red"' "$WH")" -eq "$(grep -c '^  \[ROT\]' "$T/w1/rep.txt")" ] && [ "$(grep -c 'class="f yel"' "$WH")" -eq "$(grep -c '^  \[GELB\]' "$T/w1/rep.txt")" ] && ok "jede rote und gelbe Zeile des Text-Reports steht im HTML" || bad "Befundzeilen im HTML"
grep -q "Content-Security-Policy.*default-src 'none'" "$WH" && [ "$(grep -ci '<script\|<img\|<iframe\|<link\|<form\| on[a-z]*=' "$WH")" -eq 0 ] && [ "$(grep -o 'href="[^#"][^"]*"' "$WH" | grep -v '^href="data:image/png;base64,' | sort -u | tr -d '\n')" = 'href="https://ceterion.com/netscaler-quickcheck"' ] && ok "HTML ohne Script, ohne Nachladen, mit Content-Security-Policy; einziger Link ist die feste Projektadresse" || bad "HTML enthaelt aktive Inhalte oder fremde Links"
[ "$(grep -c '<svg class="lg" role="img" aria-label="ceterion"' "$WH")" -eq 1 ] && grep -q '<title>ceterion netscaler-quickcheck: ' "$WH" && grep -q 'class="foot">netscaler-quickcheck 18\.[0-9]* (' "$WH" && ok "ceterion-Layout: Logo eingebettet, Titel und Fuss mit Version und Regelstand" || bad "ceterion-Layout"
mkdir "$T/w2"; cat > "$T/w2/x.txt" <<'XEOF'
ns_quickcheck 18.22  host=gw<script>alert(1)</script>  modus=offline
== 4 Test <img src=x onerror=alert(2)> ==
  [ROT]   Befund mit <script>alert(3)</script> und "onmouseover="alert(4) und 'x' & </div></main><h1>
          | Detail </pre><script>alert(5)</script> <a href="javascript:alert(6)">klick</a>
  198.51.100.1     kat<script>          bekannt <b>fett</b>
ACTION: INVESTIGATE<script>alert(8)</script>
RESULT host=gw-01 red=1 yellow=0 orange=0 action=INVESTIGATE build=<b>x</b> window=72h
XEOF
( cd "$T/w2" && sh "$REPO/ns_quickcheck.sh" --html "$T/w2/x.txt" > "$T/w2/out" 2>&1 ); W2=$?
[ "$W2" -eq 0 ] && [ -s "$T/w2/x.html" ] && [ "$(grep -ci '<script\|<img\|<b>fett\|<a href="javascript\|onmouseover="alert' "$T/w2/x.html")" -eq 0 ] && grep -q '&lt;script&gt;alert(3)&lt;/script&gt;' "$T/w2/x.html" && grep -q '&#39;x&#39; &amp; &lt;/div&gt;' "$T/w2/x.html" && ok "--html: Text von Absendern wird vollstaendig maskiert" || bad "Maskierung im HTML"
[ "$(ls "$T/w2" | grep -c .)" -eq 3 ] && ok "--html <datei> laeuft ohne Appliance und hinterlaesst keine Reportdatei" || bad "--html hinterlaesst Dateien: $(ls "$T/w2" | tr '\n' ' ')"
( cd "$T/w2" && sh "$REPO/ns_quickcheck.sh" --html "$T/w2/fehlt.txt" > /dev/null 2>&1 ); [ $? -eq 3 ] && ok "--html mit fehlender Datei: Exit 3" || bad "--html mit fehlender Datei"
for RF in blocked-leak.de compromised.en; do cp "$REPO/docs/testdata/reference/$RF.txt" "$T/w2/$RF.txt"; ( cd "$T/w2" && sh "$REPO/ns_quickcheck.sh" --lang "${RF##*.}" --html "$T/w2/$RF.txt" > /dev/null 2>&1 )
  cmp -s "$T/w2/$RF.html" "$REPO/docs/testdata/reference/html/$RF.html" && ok "HTML-Referenz $RF identisch" || bad "HTML-Referenz $RF weicht ab (docs/testdata/reference/html)"; done

# 14 Zweite Sperrliste (18.24): QUICKCHECK_BLOCK_LIST, juengstes Sperrdatum gilt, Datum in der Zukunft ungueltig, RESULT mit version= und block_list=
mkdir "$T/q1"; cp "$REPO/ns_quickcheck.rules" "$T/q1/r"; chmod 600 "$T/q1/r"; cp "$FX3/ns_quickcheck.blocked_ips" "$T/q1/op"; printf '198.51.100.99 ; 2099-01-01 ; Zukunft\n' >> "$T/q1/op"
printf '198.51.100.45 ; 2026-10-23 ; ns_quickcheck_block: blocked_leak, erneut gesperrt\n203.0.113.77 ; 2026-10-20 ; ns_quickcheck_block: Einzeladresse juenger als das Netz\n198.51.100.61 ;  ; ns_quickcheck_block/ext: ohne Datum\n' > "$T/q1/ns_quickcheck_block.blocked_ips"
chmod 600 "$T/q1/op" "$T/q1/ns_quickcheck_block.blocked_ips"; printf 'QUICKCHECK_BLOCK_LIST=%s\n' "$T/q1/ns_quickcheck_block.blocked_ips" > "$T/q1/c"; chmod 600 "$T/q1/c"
sh "$REPO/ns_quickcheck.sh" --from "$FX3" --rules "$T/q1/r" --conf "$T/q1/c" --blocked "$T/q1/op" --hours 1000000 --out "$T/q1/rep.txt" > /dev/null 2>&1
grep -qa 'Sperrliste des Sperr-Scripts: 3 Eintrag/Eintraege gelesen (ns_quickcheck_block.blocked_ips)' "$T/q1/rep.txt" && grep -qa ' block_list=3 ' "$T/q1/rep.txt" && ok "QUICKCHECK_BLOCK_LIST wird gelesen, INFO im Kopf, block_list=3 in RESULT" || bad "zweite Sperrliste"
! grep -a -A4 'Sperre greift nicht: ' "$T/q1/rep.txt" | grep -qa '198.51.100.45' && ok "Adresse in beiden Listen: das juengere Datum gilt, Ereignisse davor sind kein Leck" || bad "juengstes Sperrdatum (zwei Dateien)"
grep -a -A4 'Sperre greift nicht: 1 gesperrte' "$T/q1/rep.txt" | grep -qa '203.0.113.77     Sperre ab 2026-10-20.*: 1 Ereignis' && ok "Einzeladresse und Netz: das juengere Datum gilt, das Ereignis danach bleibt Rot" || bad "juengstes Sperrdatum (Netz)"
grep -qa 'WARN.*Sperrliste op: Zeile(n) 9 uebergangen, Sperrzeitpunkt liegt in der Zukunft' "$T/q1/rep.txt" && ok "Sperrdatum in der Zukunft: Zeile uebergangen, WARN mit Zeilennummer" || bad "Datum in der Zukunft"
grep -qa 'WARN.*3 Eintrag/Eintraege ohne Sperrdatum (Zeile(n) op: 5 6; ns_quickcheck_block.blocked_ips: 3)' "$T/q1/rep.txt" && ok "Eintraege ohne Datum aus beiden Listen, mit Dateinamen" || bad "ohne Datum ueber zwei Listen"
grep -qaE '^RESULT host=[^ ]+ version=[0-9]+\.[0-9]+ build=' "$T/q1/rep.txt" && ok "RESULT traegt version= als einfachen Wert" || bad "version= in RESULT"
[ "$(grep -ac 'ns_quickcheck_block:' "$(ls "$T/q1"/*_anon.txt | head -1)")" -eq 0 ] && ok "Bemerkungen der zweiten Sperrliste fehlen im anon-Report" || bad "Bemerkung der zweiten Liste im anon-Report"
mkdir "$T/q2"; cp "$REPO/ns_quickcheck.rules" "$T/q2/r"; chmod 600 "$T/q2/r"
qrun() { printf 'QUICKCHECK_BLOCK_LIST=%s\n' "$2" > "$T/q2/c"; chmod 600 "$T/q2/c"; sh "$REPO/ns_quickcheck.sh" --from "$FX" --rules "$T/q2/r" --conf "$T/q2/c" --hours 72 --out "$T/q2/$1.txt" > "$T/q2/$1.out" 2>&1; }
qrun miss "$T/q2/gibt_es_nicht"; : > "$T/q2/leer"; chmod 600 "$T/q2/leer"; qrun leer "$T/q2/leer"; qrun off ""; printf '198.51.100.61 ; 2026-10-05 ; x\n' > "$T/q2/offen"; chmod 664 "$T/q2/offen"; qrun offen "$T/q2/offen"
grep -qa ' block_list=missing ' "$T/q2/miss.txt" && ! grep -qa 'Sperr-Scripts\|WARN.*Sperrliste' "$T/q2/miss.txt" && ok "Datei fehlt: block_list=missing, keine Meldung" || bad "fehlende zweite Sperrliste"
grep -qa ' block_list=0 ' "$T/q2/leer.txt" && grep -qa 'INFO.*Sperrliste des Sperr-Scripts: 0 Eintrag' "$T/q2/leer.txt" && ! grep -qa 'WARN.*Sperrliste' "$T/q2/leer.txt" && ok "leere Datei: block_list=0, nur INFO, keine WARN" || bad "leere zweite Sperrliste"
grep -qa ' block_list=off ' "$T/q2/off.txt" && ok "Parameter leer: block_list=off" || bad "abgeschaltete zweite Sperrliste"
grep -qa ' block_list=ignored ' "$T/q2/offen.txt" && grep -qa 'WARN.*Sperrliste offen nicht gelesen' "$T/q2/offen.txt" && ok "fuer Gruppe schreibbar: nicht gelesen, block_list=ignored, WARN" || bad "schreibbare zweite Sperrliste"

# 15 Kontozahlen und Spalten grund, konto_adressen, konten_norm (18.24)
mkdir "$T/k1"; cp -r "$FX" "$T/k1/fx"; cp "$REPO/ns_quickcheck.rules" "$T/k1/r"; chmod 600 "$T/k1/r"
kl() { printf 'Oct 23 %s <local0.info> 192.0.2.5 10/23/2026:%s GMT gw-01 0-PPE-0 : default AAA LOGIN_FAILED %s 0 :  User %s - Client_ip %s - Nat_ip "Mapped Ip" - Vserver 203.0.113.10:443 - Failure_reason "External authentication server denied access" - Browser Mozilla\n' "$1" "$1" "$2" "$3" "$4" >> "$T/k1/fx/var/log/ns.log"; }
i=0; while [ "$i" -lt 21 ]; do kl "$(printf '10:%02d:00' "$i")" "$((40000 + i))" victim 198.51.100.70; i=$((i + 1)); done
kl 11:00:00 40100 victim 198.51.100.71; kl 11:05:00 40101 victim 198.51.100.71
kl 11:10:00 40110 victim 198.51.100.72; kl 11:11:00 40111 anna 198.51.100.72; kl 11:12:00 40112 anna@corp.example 198.51.100.72
i=0; while [ "$i" -lt 11 ]; do kl "$(printf '12:00:%02d' "$i")" "$((40200 + i))" "u$i" 198.51.100.73; i=$((i + 1)); done; kl 12:00:20 40220 victim 198.51.100.73
sh "$REPO/ns_quickcheck.sh" --from "$T/k1/fx" --rules "$T/k1/r" --hours 1000000 --out "$T/k1/rep.txt" > /dev/null 2>&1
KL="$T/k1/rep_ips.tsv"; kf() { grep "^aaa_bruteforce	$1	" "$KL" | cut -f"$2"; }
[ "$(kf 198.51.100.70 6-11)" = "1	0	0	bf_account	4	1" ] && ok "Adresse mit einem Konto als Brute-Force-Ziel: konten=1 statt leer, grund=bf_account, konto_adressen=4" || bad "bf_account: $(kf 198.51.100.70 6-11)"
[ "$(kf 198.51.100.71 6-11)" = "1	0	0	bf_account	4	1" ] && ok "Adresse unter allen Adress-Schwellen: Kontozahlen gefuellt" || bad "Adresse unter den Schwellen: $(kf 198.51.100.71 6-11)"
[ "$(kf 198.51.100.72 6)" = 3 ] && [ "$(kf 198.51.100.72 11)" = 2 ] && ok "user und user@domain: konten=3 unveraendert, konten_norm=2" || bad "konten_norm: $(kf 198.51.100.72 6-11)"
[ "$(kf 198.51.100.73 9)" = machine_rate ] && [ "$(kf 198.51.100.73 10)" = 4 ] && ok "Maschine und Brute-Force-Konto zugleich: der staerkere Grund machine_rate gilt" || bad "Rangfolge grund: $(kf 198.51.100.73 6-11)"
KC="$T/k1/ns_quickcheck_observed_ips.tsv"; [ "$(grep '^aaa_bruteforce	198.51.100.72	' "$KC" | cut -f12-16)" = "3	0	bf_account	4	2" ] && ok "kumulierte Liste: Spalte 12 und 13 unveraendert, 14 bis 16 grund, konto_adressen_max, konten_norm_max" || bad "kumulierte Spalten: $(grep '^aaa_bruteforce	198.51.100.72	' "$KC" | cut -f12-16)"
printf 'aaa_sleeper\t198.51.100.80\t5\t72\t5\t72\t3\t2026-10-01 03:00\t2026-10-03 03:00\tns.log alt\t\t\t\n' >> "$KC"
sh "$REPO/ns_quickcheck.sh" --from "$T/k1/fx" --rules "$T/k1/r" --hours 1000000 --out "$T/k1/rep2.txt" > /dev/null 2>&1
[ "$(grep '^aaa_sleeper	198.51.100.80	' "$KC" | awk -F'\t' '{ print NF ":" $12 ":" $14 ":" $16 }')" = "16:::" ] && ok "Altzeile der kumulierten Liste: neue Spalten leer, nicht 0" || bad "Altzeile: $(grep '^aaa_sleeper	198.51.100.80	' "$KC" | awk -F'\t' '{ print NF ":" $12 ":" $14 ":" $16 }')"
grep -q '"reason": "machine_rate", "account_addresses": 4' "$T/k1/rep.json" && grep -q '"accounts_norm": 2' "$T/k1/rep.json" && ok "JSON: reason, account_addresses, accounts_norm je Adresse" || bad "JSON-Felder der Adressen"

# 16 Schnittstellen (18.24): was lesende Werkzeuge erwarten, steht im README 7.3 und im Report
IFOK=1; for K in host version build window red yellow orange blocked_seen block_list coverage action rules runtime; do grep -qaE "^RESULT .* ?$K=[^ ]+" "$T/q1/rep.txt" || { IFOK=0; echo "runtest: RESULT ohne $K"; }; done
[ "$IFOK" -eq 1 ] && ok "RESULT-Zeile traegt die zugesagten Felder" || bad "RESULT-Felder"
IFOK=1; for C in $(grep -o 'ip_note\(_aaa\)\{0,1\} [a-z_]*' "$REPO/ns_quickcheck.sh" | awk 'length($2) > 3 { print $2 }' | sort -u) blocked_leak; do
  for RD in ns_quickcheck_README.md ns_quickcheck_README.en.md; do sed -n '/^### 7\.3 /,/^## 8\. /p' "$REPO/$RD" | grep -q "\`$C\`" || { IFOK=0; echo "runtest: Kategorie $C fehlt in $RD 7.3"; }; done; done
[ "$IFOK" -eq 1 ] && ok "jede Kategorie, die das Script schreibt, steht in README 7.3 (de und en)" || bad "Kategorien im README"
grep -q '"version": "[0-9]*\.[0-9]*"' "$T/q1/rep.json" && grep -q '"rules": "' "$T/q1/rep.json" && grep -q '"block_list": "3"' "$T/q1/rep.json" && ok "JSON traegt version, rules und block_list" || bad "JSON-Schnittstelle"

# 17 Simple ACLs (18.25): Regeln gezaehlt, Vermerk am Sperr-Befund ueber srcIP, Herkunft ueber das Praefix, Liste der Sperrzeile
grep -qa 'INFO.*Simple ACLs: 3 Regel(n), 2 mit Laufzeit, 2 vom Sperr-Script (Praefix qcb_)' "$T/b1/rep.txt" && ok "Simple ACLs: Regeln gezaehlt, mit Laufzeit und Herkunft" || bad "Zaehlung der Simple ACLs"
grep -a '198.51.100.45    Sperre ab' "$T/b1/rep.txt" | grep -qa 'Liste: b\. Simple ACL aktiv (Sperr-Script): Port 443+80, Rest 20 min, Hits 12' && ok "Vermerk: Liste, Herkunft, Ports, kleinste Restlaufzeit, Summe der Hits" || bad "Vermerk zur Simple ACL"
grep -a '198.51.100.46    Sperre ab' "$T/b1/rep.txt" | grep -qa 'Simple ACL aktiv (andere Regel): alle Ports, ohne Laufzeit, Hits 3' && ok "Regel ohne Praefix, Port und Laufzeit: andere Regel, alle Ports" || bad "Regel ohne Praefix"
! grep -a '203.0.113.77     Sperre ab' "$T/b1/rep.txt" | grep -qa 'Simple ACL' && ok "Zeile aus der Datei des Betreibers ohne Regel: kein Vermerk" || bad "Vermerk bei Betreiberzeile ohne Regel"
grep -qa 'Am Sperrtag: nichts zu tun' "$T/b1/rep.txt" && grep -qa 'Ohne Datum: Sperrdatum in der genannten Sperrliste' "$T/b1/rep.txt" && grep -qa 'ACL aus ns.conf: die Config kennt kein Sperrdatum' "$T/b1/rep.txt" && ok "Hinweis je Gruppe statt Sammeltext" || bad "Hinweise je Gruppe"
grep -a -A4 'Sperre greift nicht: 1 gesperrte' "$T/q1/rep.txt" | grep -qa '203.0.113.77 .*Liste: ns_quickcheck_block.blocked_ips\. Keine Simple ACL aktiv' && ok "Zeile aus der Liste des Sperr-Scripts ohne Regel: Keine Simple ACL aktiv" || bad "Vermerk keine Regel"
grep -qa 'INFO.*Sperrliste ns_quickcheck_block.blocked_ips: 2 von 3 Adresse(n) ohne aktive Simple ACL' "$T/q1/rep.txt" && ok "INFO: Adressen der zweiten Liste ohne aktive Regel" || bad "INFO ohne aktive Regel"
mkdir "$T/s1"; cp -r "$FX3" "$T/s1/fx"; cp "$REPO/ns_quickcheck.rules" "$T/s1/r"; cp "$FX3/ns_quickcheck.blocked_ips" "$T/s1/b"; chmod 600 "$T/s1/r" "$T/s1/b"
srun() { sh "$REPO/ns_quickcheck.sh" --from "$T/s1/fx" --rules "$T/s1/r" --blocked "$T/s1/b" --hours 1000000 --out "$T/s1/$1.txt" $2 $3 > /dev/null 2>&1; }
printf 'ERROR: Not authorized to execute this command [show ns simpleacl]\n' > "$T/s1/fx/state/show_ns_simpleacl.txt"; srun err
grep -qa 'WARN.*Simple ACLs nicht lesbar (show ns simpleacl): ERROR: Not authorized' "$T/s1/err.txt" && ! grep -qa 'Simple ACL aktiv\|Simple ACL: Stand' "$T/s1/err.txt" && ok "Abfrage scheitert: WARN, kein Vermerk" || bad "WARN bei gescheiterter Abfrage"
rm "$T/s1/fx/state/show_ns_simpleacl.txt"; srun ohne
! grep -qa 'Simple ACL' "$T/s1/ohne.txt" && grep -qa 'Liste: b' "$T/s1/ohne.txt" && ok "ohne CLI-Ebene: kein Vermerk zur Simple ACL, Liste bleibt genannt" || bad "Lauf ohne Simple-ACL-Daten"
printf ' Done\n' > "$T/s1/fx/state/show_ns_simpleacl.txt"; printf 'QUICKCHECK_BLOCK_ACL_PREFIX=""\n' > "$T/s1/c"; chmod 600 "$T/s1/c"; srun leer --conf "$T/s1/c"
! grep -qa 'WARN.*Simple ACLs\|INFO.*Simple ACLs:' "$T/s1/leer.txt" && ok "keine Regeln: keine Zeile, keine WARN" || bad "leere Simple-ACL-Ausgabe"

# 18 Sperrdatum mit Uhrzeit (18.25): der Sperrtag ist entscheidbar; ein Zeitpunkt in der Zukunft ist ungueltig; Listen fuehren weiter das Datum
printf '198.51.100.46 ; 2026-10-21 09:30 ; vor dem Request um 10:00\n198.51.100.47 ; 2026-10-21T10:30 ; nach dem Request um 10:00:01\n198.51.100.48 ; 2026-10-21 9:30 ; Uhrzeit im falschen Format\n198.51.100.45 ; 2026-12-02 23:59 ; heute, spaeter\n' > "$T/s1/b"
rm "$T/s1/fx/state/show_ns_simpleacl.txt"; QC_NOW=$(perl -MTime::Local -e 'print timelocal(0,0,12,2,11,2026)') srun zeit
grep -a -A3 'Sperre greift nicht: 1 gesperrte' "$T/s1/zeit.txt" | grep -qa '198.51.100.46    Sperre ab 2026-10-21 09:30.*: 1 Ereignis(se) nach dem Sperrdatum' && ok "Ereignis am Sperrtag nach der Uhrzeit ist Rot" || bad "Sperrzeit: Rot am Sperrtag"
! grep -a '198.51.100.47' "$T/s1/zeit.txt" | grep -qa 'Sperrtag\|nach dem Sperrdatum' && ok "Ereignis am Sperrtag vor der Uhrzeit: kein Befund" || bad "Sperrzeit: Ereignis vor der Uhrzeit"
grep -qa '198.51.100.48    gesperrt ohne Datum' "$T/s1/zeit.txt" && ok "Uhrzeit im falschen Format zaehlt als ohne Datum" || bad "falsches Zeitformat"
grep -qa 'WARN.*Zeile(n) 4 uebergangen, Sperrzeitpunkt liegt in der Zukunft' "$T/s1/zeit.txt" && ok "Uhrzeit heute in der Zukunft: Zeile uebergangen" || bad "Sperrzeit in der Zukunft"
grep -q '^blocked_leak	198.51.100.46	.*|2026-10-21|	' "$T/s1/zeit_ips.tsv" && ok "Adressliste fuehrt in der Spalte gesperrt weiter nur das Datum" || bad "Datum in der Adressliste"

# 19 Service-Konten (18.25): SERVICE_USERS nimmt Konto- und Bindungszeilen aus Rot und Gelb; Command-Policy ist Gelb; superuser bleibt Befund
mkdir "$T/u1"; cp -r "$FX" "$T/u1/fx"; cp "$REPO/ns_quickcheck.rules" "$T/u1/r"; chmod 600 "$T/u1/r"; UC="$T/u1/fx/flash/nsconfig"; [ -d "$UC" ] || UC="$T/u1/fx/nsconfig"
cp "$UC/ns.conf" "$UC/ns.conf.0"; printf 'add system user svc-block 1234abcd -encrypted\nadd system cmdPolicy cp_svc_block ALLOW "(^show ns simpleacl)|(^add ns simpleacl .*)"\nbind system user svc-block cp_svc_block 100\n' >> "$UC/ns.conf"
urun() { sh "$REPO/ns_quickcheck.sh" --from "$T/u1/fx" --rules "$T/u1/r" --hours 72 --out "$T/u1/$1.txt" $2 $3 > /dev/null 2>&1; }
urun ohne
grep -qa 'ROT.*gespeicherte Config-Aenderung(en) an User' "$T/u1/ohne.txt" && grep -qa 'Lokale System-User neben nsroot: svc-block' "$T/u1/ohne.txt" && grep -qa '^ACTION: FORENSICS_FIRST' "$T/u1/ohne.txt" && ok "ohne SERVICE_USERS: Rot und Gelb wie bisher" || bad "Lauf ohne SERVICE_USERS"
printf 'SERVICE_USERS="svc-block anderes-konto"\n' > "$T/u1/c"; chmod 600 "$T/u1/c"; urun mit --conf "$T/u1/c"
! grep -qa '\[ROT\].*gespeicherte Config-Aenderung(en) an User\|\[GELB\].*Lokale System-User neben nsroot' "$T/u1/mit.txt" && ! grep -qa '^ACTION: FORENSICS_FIRST' "$T/u1/mit.txt" && ok "mit SERVICE_USERS: kein Rot, kein Gelb zum Konto, kein FORENSICS_FIRST" || bad "SERVICE_USERS: Rot oder Gelb bleibt"
grep -qa 'INFO.*Service-Konto (svc-block): 2 Config-Zeile(n)' "$T/u1/mit.txt" && grep -a -A2 'Service-Konto (svc-block)' "$T/u1/mit.txt" | grep -qa 'bind system user svc-block cp_svc_block' && ok "Konto- und Bindungszeile als INFO sichtbar" || bad "INFO zum Service-Konto"
grep -qa 'GELB.*1 Config-Zeile(n) zur Command-Policy eines Service-Kontos' "$T/u1/mit.txt" && grep -qa '"code": "CHECK_SVC_POLICY_YEL"' "$T/u1/mit.json" && ok "neue Command-Policy des Service-Kontos ist Gelb mit eigenem Code" || bad "Gelb zur Command-Policy"
grep -qa 'INFO.*Service-Konten (SERVICE_USERS): svc-block anderes-konto' "$T/u1/mit.txt" && ok "Kopf nennt die Service-Konten" || bad "Service-Konten im Kopf"
printf 'bind system user svc-block superuser 100\nadd system user svc-blockx 1234abcd -encrypted\n' >> "$UC/ns.conf"; urun su --conf "$T/u1/c"
grep -a -A4 'ROT.*gespeicherte Config-Aenderung(en) an User' "$T/u1/su.txt" | grep -qa 'bind system user svc-block superuser' && grep -qa 'Lokale System-User neben nsroot: svc-blockx' "$T/u1/su.txt" && ok "Bindung an superuser und aehnlich benanntes Konto bleiben Befund" || bad "superuser-Bindung oder Namensvergleich"

# 20 Vergleich nur mit dem letzten Lauf gleichen Fensters (18.25)
mkdir "$T/v1"; vrun() { run "$T/v1/ns_quickcheck_gw-01_$1.txt" --hours "$2"; }
vrun 20261201_080000 72; vrun 20261201_090000 24
grep -qa 'Vergleich mit dem letzten Lauf entfaellt: kein frueherer Lauf mit Fenster 24 h' "$T/v1/ns_quickcheck_gw-01_20261201_090000.txt" && ok "anderes Fenster: kein Vergleich, INFO" || bad "Vergleich bei anderem Fenster"
sleep 1; vrun 20261201_100000 72
grep -qa 'Vergleich mit dem letzten Lauf gleichen Fensters (20261201_080000)' "$T/v1/ns_quickcheck_gw-01_20261201_100000.txt" && ok "gleiches Fenster: Vergleich gegen den aelteren Lauf, der juengere mit anderem Fenster wird uebergangen" || bad "Vergleich bei gleichem Fenster"

# 21 Stock-Stand absent und fehlende Stock-Datei (18.28)
mkdir "$T/st1"; cp -r "$FX" "$T/st1/fx"; cp "$REPO/ns_quickcheck.rules" "$T/st1/r"; chmod 600 "$T/st1/r"
krun() { sh "$REPO/ns_quickcheck.sh" --from "$T/st1/fx" --rules "$T/st1/r" --hours 72 --out "$T/st1/ns_quickcheck_gw-01_$1.txt" > /dev/null 2>&1; }
krun 20261210_100001; ! grep -qa 'ns_monuploadd_err.pl' "$T/st1/ns_quickcheck_gw-01_20261210_100001.txt" && ok "offline ohne Verzeichnis der Stock-Datei: keine Aussage" || bad "Stock-Datei ohne Verzeichnis"
mkdir -p "$T/st1/fx/netscaler"; krun 20261210_100002
grep -qa 'INFO.*netscaler/ns_monuploadd_err.pl: Datei nicht vorhanden; fuer Build 14.1-73.64 ist kein Stock-Stand hinterlegt' "$T/st1/ns_quickcheck_gw-01_20261210_100002.txt" && ok "fehlende Stock-Datei ohne Eintrag fuer den Build: INFO" || bad "INFO fehlende Stock-Datei"
sed -i.bak 's/73\.64/73.66/g' "$T/st1/fx/manifest/meta.tsv" "$T/st1/fx/flash/nsconfig/ns.conf" "$T/st1/fx/flash/nsconfig/ns.conf.0"; krun 20261210_100003
grep -qa 'OK.*netscaler/ns_monuploadd_err.pl: nicht vorhanden, wie im Stock-Stand von 14.1-73.66' "$T/st1/ns_quickcheck_gw-01_20261210_100003.txt" && ok "Stock-Stand absent, Datei fehlt: OK" || bad "absent, Datei fehlt"
printf '#!/usr/bin/perl\n' > "$T/st1/fx/netscaler/ns_monuploadd_err.pl"; krun 20261210_100004
grep -qa 'GELB.*netscaler/ns_monuploadd_err.pl existiert (geaendert .*, sha256 [0-9a-f]*), der Stock-Stand von 14.1-73.66 enthaelt die Datei nicht' "$T/st1/ns_quickcheck_gw-01_20261210_100004.txt" && grep -qa '"code": "CHECK_HASH_PRESENT_YEL"' "$T/st1/ns_quickcheck_gw-01_20261210_100004.json" && ! grep -qa '^ACTION: FORENSICS_FIRST' "$T/st1/ns_quickcheck_gw-01_20261210_100004.txt" && ok "Stock-Stand absent, Datei existiert: Gelb mit eigenem Code, kein FORENSICS_FIRST" || bad "absent, Datei existiert"
grep -a -A2 'Vergleich mit dem letzten Lauf gleichen Fensters' "$T/st1/ns_quickcheck_gw-01_20261210_100004.txt" | sed -n 2p | grep -qa 'Neu: ' && ok "Vergleich: neuer Befund unter Neu" || bad "Vergleich Neu"
rm "$T/st1/fx/netscaler/ns_monuploadd_err.pl"; sleep 1; krun 20261210_100005
grep -a -A3 'Vergleich mit dem letzten Lauf gleichen Fensters' "$T/st1/ns_quickcheck_gw-01_20261210_100005.txt" | grep -a -A1 'Weggefallen:' | grep -qa 'CHECK_HASH_PRESENT_YEL (yellow)' && ok "Vergleich: Weggefallen steht vor den weggefallenen Befunden" || bad "Reihenfolge Weggefallen"

[ "${RUNTEST_KEEP:-0}" = 1 ] && echo "runtest: Verzeichnis $T" || rm -rf "$T"; [ "$FAIL" -eq 0 ] && echo "RUNTEST: Laufsperre, Tagesarchive, Injection-Quelle, Anonymisierer, Hostnamen, Sperrlisten, HTML-Report, Adresslisten, Simple ACLs, Sperrzeit, Service-Konten, Laufvergleich und Stock-Stand bestanden" || { echo "RUNTEST: FAIL" >&2; exit 1; }
