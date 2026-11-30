#!/bin/sh
# readme-example.sh: erneuert den Beispielreport in README 1 (Abschnitt 1, beide Sprachen) aus der Fixture clean mit dem
# aktuellen Script und Regelstand; Pfade auf Appliance-Pfade umgeschrieben. Aufruf aus dem Repo-Wurzelverzeichnis.
REPO=$(cd "$(dirname "$0")/../.." && pwd); T=$(mktemp -d); cp "$REPO/ns_quickcheck.rules" "$T/r"; chmod 600 "$T/r"
for _l in de en; do
  case $_l in de) _f="$REPO/ns_quickcheck_README.md" ;; en) _f="$REPO/ns_quickcheck_README.en.md" ;; esac
  sh "$REPO/ns_quickcheck.sh" --from "$REPO/docs/testdata/fixtures/clean" --rules "$T/r" --hours 72 --lang $_l --no-out 2>/dev/null \
    | sed -E "s#$REPO/docs/testdata/fixtures/clean#/var/nssnapshot/tmp/set#g; s#$T/r#/var/nssnapshot/ns_quickcheck.rules#g; s#$REPO/#/var/nssnapshot/#g" > "$T/ex.$_l"
  awk -v ex="$T/ex.$_l" 'BEGIN { n=0 } /^```$/ { n++; if (n==1) { print; while ((getline l < ex) > 0) print l; skip=1; next } if (n==2) { skip=0 } } skip!=1 { print }' "$_f" > "$T/new" && mv "$T/new" "$_f"
done
rm -rf "$T"; echo "readme-example: Beispielreport erneuert"
