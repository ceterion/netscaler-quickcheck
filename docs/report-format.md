# Report format (script 18.0)

Binding description of what `ns_quickcheck.sh` writes per run, for the Collector and anyone reading reports by machine. German text in the report is data; field names are stable.

## Files per run

| File | Content |
|---|---|
| `ns_quickcheck_<host>_<ts>.txt` | the report as printed; last line is `RESULT ...` |
| `ns_quickcheck_<host>_<ts>.json` | structured copy (below) |
| `ns_quickcheck_<host>_<ts>_ips.tsv` | foreign addresses of this run, one line per category and address |
| `ns_quickcheck_observed_ips.tsv` | cumulative address list of the appliance, kept across runs |
| `ns_quickcheck_<alias>_<ts>_anon.txt`, `_anon.json` | anonymized copies; `<alias>` is the mapped host name |

`<ts>` is `YYYYMMDD_HHMMSS` in appliance local time.

## RESULT line

Space-separated `key=value`, one line, always last in the report:

| Key | Values | Meaning |
|---|---|---|
| `host`, `build`, `mode`, `cli`, `window` | text | appliance, build string, `online` or `offline`, `nscli` or `none`, log window in hours (`168h`) |
| `saml`, `vuln96`, `vuln63`, `vuln79`, `isn_open` | 0 or 1 | SAML configured; a CTX697096 CVE open (since 17.38 strictly CTX697096; before, any open CVE); a CTX697263 (PHP2Shell) CVE open; a SAML CVE open; Enhanced ISN missing |
| `vuln_open` | integer | number of open CVE rows across all bulletins (17.38) |
| `traces`, `mitigation`, `unsaved`, `save_missing`, `compromise` | 0 or 1 | attack traces found; mitigation policy bound; unsaved config lines; `save ns config` missing; compromise indicator found |
| `red`, `yellow`, `orange` | integer | finding counts by colour; orange = covered by the operator's block list |
| `blocked_seen` | integer | blocked addresses observed in this run |
| `lang` | `de` or `en` | output language of this run (18.0) |
| `shell_sessions`, `shell_suspect` | n | shell sessions in the window from bash.log and those with suspicious commands (18.1) |
| `new`, `gone` | n | red/yellow finding codes new or vanished against the newest previous JSON of the host in the report directory (18.1); 0 when there is no previous run |
| `crashes` | integer | crash events in the window (Pitboss, kernel, Apache error log, core files), one per process and PID (17.41) |
| `trusted_seen` | integer | trusted addresses (trusted list) active in this run, each reported as `[TRUST]` |
| `coverage` | `full`, `partial` | whether every core check had data; `partial` never yields `OK` |
| `action` | `OK`, `UPDATE`, `INVESTIGATE`, `FORENSICS_FIRST` | verdict; exit code 0 for `OK`, 1 for `INVESTIGATE`, 2 for `UPDATE` and `FORENSICS_FIRST`; exit 3 means the run aborted before a verdict (rules file or core variable missing, option without value) and no `RESULT` line is written |
| `rules`, `custom` | stand | `RULES_VERSION`; `CUSTOM_VERSION` or `none` |
| `script_sha256`, `rules_sha256`, `custom_sha256` | hex | hashes of what ran |
| `cve_custom`, `cve_conflict` | integer | CVE lines from the custom file; lines that diverge from the rules file |
| `runtime` | seconds | wall time |

## JSON

```
{ "script": "ns_quickcheck", "version": "18.0", "host": "...", "ts": "...",
  "result": { all RESULT keys as strings },
  "mitigation_hits": { "<policy>": "<hits>" },
  "observed_ips": [ { "category": "...", "ip": "...", "count": n, "observed_in": "...", "accounts": n, "accounts_ok": n, "fails_no_account": n,   (AAA categories only, 18.16)
  "blocked": "<remark>|<since>" or "" } ],
  "red":    [ { "code": "KEY", "text": "...", "details": [ "..." ] } ],
  "yellow": [ { "code": "KEY", "text": "...", "details": [ "..." ] } ],
  "orange": [ { "code": "KEY", "text": "...", "details": [ "..." ] } ],
  "trust":  [ { "code": "KEY", "text": "...", "details": [ "..." ] } ],
  "aliases": ["CVE-2026-111348"],   (only on CVE objects whose ID was renamed, from CVE_ALIAS, 18.14)
  "profile": [ { "block": "block4", "start": "HH:MM:SS", "end": "HH:MM:SS", "seconds": n } ],   (only with QC_PROFILE=1, 18.5)
  "source_url": "https://ceterion.com/netscaler-quickcheck" }
```

Finding `text` is the headline as printed (without the colour tag); `details` are the indented `|` lines in order. URLs are defanged (`hxxp`); addresses are not.

## Address lists

Per-run file: tab-separated `category`, `ip`, `count`, `observed_in`, `blocked` (`<remark>|<since>` or empty). Header lines start with `#`.

Cumulative file, 11 tab-separated columns: `category`, `ip`, `count_last`, `last_window_h`, `count_max`, `max_window_h`, `days`, `first_seen`, `last_seen`, `observed_in`, `blocked`. `days` counts calendar days on which a run saw the address (several runs on one day count once); counts are per run and never summed, because every run reads the same logs again.

Categories: `payload_download_host`, `injection_source`, `injection_source_candidate`, `dropper_requester`, `outbound_hit`, `webshell_probe`, `webshell_hit`, `webserver_direct`, `mgmt_access`, `ssh_login_external`, `ssh_bruteforce`, `aaa_bruteforce`, `aaa_sleeper`, `aaa_hit`. `csp_scanner`: address that posted CSP reports with an injection payload to the logon page (18.1). `shell_source`: logon address before a shell session with suspicious commands (18.1). `aaa_shared`: address with many successful logons from many accounts (proxy, NAT, carrier), failures reported as INFO, never in the share file (18.1). `crash_trigger`: address whose request preceded a process crash by at most 120 seconds (17.41). Addresses from the trusted list appear with the prefix `trusted_` (for example `trusted_webshell_probe`); the import command in the file header excludes them. Own, RFC 1918 and `MGMT_NET_RE` addresses never appear.

## Verdict rules

1. `FORENSICS_FIRST` if `compromise=1`.
2. `UPDATE` if a CVE is open or the train is end-of-life and no traces.
3. `INVESTIGATE` if traces without bound mitigation, any yellow finding, Enhanced ISN missing, or `coverage=partial`.
4. `OK` otherwise; orange findings alone keep `OK`.

## Compatibility

Keys are only added, never renamed. A consumer must ignore unknown keys and categories. Changes are listed in `CHANGELOG.md` under the script version.

## Anonymized lists and share file (17.32)

`ns_quickcheck_<anonhost>_<ts>_ips_anon.tsv` and `ns_quickcheck_observed_ips_anon.tsv`: same columns as the originals, host name replaced, remarks of the block and trusted lists removed (`gesperrt` keeps only the date, `(trusted ...)` keeps only the expiry), mapping table applied. `ns_quickcheck_<anonhost>_<ts>_share.tsv`: `kategorie`, `ip`, `zuerst`, `zuletzt`, `tage`, `anzahl_max`, `max_fenster_h`, `anzahl_zuletzt`, `regeldatei` (ja/nein); only `payload_download_host`, `injection_source`, `webshell_hit`, `outbound_hit`, `aaa_bruteforce`, `aaa_maschine`, `aaa_hit`, `ssh_bruteforce` and `dropper_requester` with `anzahl_max` >= 3; no `trusted_*`, no probing categories, no appliance identifier.

## Finding codes (18.0)

Every finding in `red`, `yellow`, `orange` and `trust` carries `code`, the key of its message in the catalog (`ns_quickcheck.msg.<lang>`), for example `TRACE_CRASH_RED` or `AAA_SPRAY_YEL`. Codes are stable across languages and across rewordings of the text; a Collector should key on `code`, not on the text. The result line carries `lang` and `msg_sha256` (hash of the catalog used).

## Account files (18.1)

Three tab-separated files per run, mode 600; anonymized copies only with `ANON_ACCOUNTS=1` (18.5), otherwise on demand with `--anon <file>` (`_anon.tsv`; accounts and internal addresses mapped, attacker addresses kept). Comment lines start with `#`, the first data line is the header.

- `ns_quickcheck_<host>_<ts>_accounts.tsv`: `konto fehl erfolg adressen erster_fehl letzter_fehl erfolg_nach_fehl lage`, one row per account with failed attempts in the window; `lage` is the advice code A to G of the account's address, `-` if none.
- `ns_quickcheck_<host>_<ts>_logons.tsv`: `konto konto_roh zeit adresse ergebnis detail`, one row per event; `ergebnis` is `fail`, `ok`, `factor_ok` or `factor_fail`; `detail` the failure reason, `login <client>` or `factor <name> succeeded|failed`; `adresse` is `-` for factor lines; `konto` normalized (lower case, domain prefix removed), `konto_roh` as in the log.
- `ns_quickcheck_observed_accounts.tsv`: `konto zuerst zuletzt tage fehl_gesamt erfolg_gesamt adressen_max letzte_lage last_epoch`, cumulated over all runs of the appliance, never deleted; only events newer than `last_epoch` are added, so overlapping windows do not double count. Accounts with `tage >= ACC_DAYS_MIN` and `erfolg_gesamt = 0` raise a yellow finding.
