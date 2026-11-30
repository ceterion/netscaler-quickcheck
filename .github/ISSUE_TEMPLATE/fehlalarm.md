---
name: Fehlalarm / False positive
about: Eine rote oder gelbe Zeile, die ein Stock-Zustand oder eine legitime Konfiguration ist / A red or yellow line that is a stock state or legitimate configuration
title: "[Fehlalarm] <Prüfung> auf <Build>"
labels: false-positive
---

Fields in German; answers in German or English are both fine.

**Build und Plattform** (z. B. 13.1-64.29 VPX, 14.1-73.46 FIPS):

**Script- und Regelversion** (Kopfzeile des Reports, `regeln=`):

**Gemeldete Zeile** (anonymisiert: Hostnamen, Benutzer, Quell-IPs ersetzen; Angreifer-IPs und Pfade stehen lassen):

```
[GELB] ...
```

**Warum legitim** (Stock-Zustand des Builds, eigene Konfiguration, Monitoring, Theme):

**Vorschlag** (Regeldatei-Variable, Whitelist-Typ, oder "unklar"):

**Belege** (Ausgabe von `ls`, `sockstat`, `crontab -l`, Hersteller-Doku, falls vorhanden):

Hinweis: Stock-Zustände eines Builds kommen in die Regeldatei (gilt für alle), Betreiberkonfiguration in die Whitelist (gilt nur bei dir). Bitte keine vollständigen Reports oder Logs anhängen.
