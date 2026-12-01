#!/bin/sh
# runtest.sh: prueft Laufsperre und Tagesarchive (18.17) offline gegen die Fixture clean, dazu Injection-Quelle, Anonymisierer, Hostnamen, Sperrliste und HTML-Report (18.18 bis 18.23).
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

[ "${RUNTEST_KEEP:-0}" = 1 ] && echo "runtest: Verzeichnis $T" || rm -rf "$T"; [ "$FAIL" -eq 0 ] && echo "RUNTEST: Laufsperre, Tagesarchive, Injection-Quelle, Anonymisierer, Hostnamen, Sperrliste und HTML-Report bestanden" || { echo "RUNTEST: FAIL" >&2; exit 1; }
