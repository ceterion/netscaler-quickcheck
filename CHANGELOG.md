# Changelog

English summary. The German version [CHANGELOG.de.md](CHANGELOG.de.md) is leading and carries the full detail per version; this file is brought in line at the latest with each release. Full release notes per release: `docs/releases/` (also the text of the GitHub release). The rule changelog `ns_quickcheck.rules.changelog.md` is kept in German only.

## v18.28 (2026-12-10)

README fix: the command policy for the service user contained `?`. The NetScaler CLI does not take the character, so the stored policy only allowed `whoami`; `show ns simpleacl` and `show ns runningConfig` were rejected. The policy uses `*` now, section 3.1 describes the check and the replacement for existing installations. A rejected `show ns runningConfig` is a WARN instead of INFO. Stock state: 14.1-73.66 no longer ships `ns_monuploadd_err.pl`; if the file is missing there, that is OK, if it exists, yellow; if it is missing on a build without an entry, an INFO is shown instead of nothing. Comparison with the last run: "Gone" precedes the vanished findings. Rules stand 2026-12-10b: target build 14.1-73.66 (published build according to a lab installation), condition of CVE-2026-120866 without a word boundary. Details: `docs/releases/v18.28.md`.

## v18.27 (2026-12-10)

Rules stand 2026-12-10: Citrix bulletin CTX697390 of 2026-12-10 with eleven CVEs per train (CVE-2026-141111 to 141121), fixed from 14.1-73.64, 13.1-64.43, 14.1-FIPS 73.64 and 13.1-FIPS 37.296. CVE-2026-141120 and 141121 apply without a configuration condition: every appliance below the fix build turns red with `UPDATE`. CVE-2026-141110 concerns the NetScaler SVM and cannot be checked. `RELEASED_14_1` is empty, the report names the fix build of the bulletin as the target. Script and catalogs are unchanged apart from the version number. Details: `docs/releases/v18.27.md`.

## v18.26 (2026-12-02)

Fix for 18.25: the script crashed on the appliance in block 5 with "Segmentation fault". The cause were two new commands that started at top level with a brace group in front of a pipe; the parser of the appliance shell fails on that. Both are written without a brace group, function and output are the same. `release.sh` rejects the form from now on, the README names `sh -n ns_quickcheck.sh` as a step after copying. Only the script changed; rules stand 2026-11-29 and catalogs as in 18.25. Details: `docs/releases/v18.26.md`.

## v18.25 (2026-12-02)

Service accounts: `SERVICE_USERS` takes local system users of other tools out of the yellow "system users besides nsroot" and out of the red of the config diff; their lines stay visible as INFO, a new or changed command policy of a service account is yellow, a binding to `superuser` stays a finding. Simple ACLs: rules are counted instead of output lines, a failed query is a WARN; the finding "block not effective" shows per address the rule with origin (`QUICKCHECK_BLOCK_ACL_PREFIX`, default `qcb_`), port, remaining lifetime and hits as well as the list of the block line, and "No simple ACL active" for lines of the block script without a rule. Block date optionally with a time (`YYYY-MM-DD HH:MM`), which makes the block day decidable. Hints of the yellow finding per group, without a fixed file name. Comparison with the last run only for the same window. Changed behaviour: the command policy of the own service user (`cp_<CLI_USER>_ro`) was INFO in the config diff and is yellow now; the text "Simple ACLs present: n line(s)" is gone. Rules stand 2026-11-29 unchanged; catalogs changed; two new parameters. Details: `docs/releases/v18.25.md`.

## v18.24 (2026-12-01)

Second block list: `QUICKCHECK_BLOCK_LIST` (default `/var/nssnapshot/ns_quickcheck_block.blocked_ips`) is read in addition to `ns_quickcheck.blocked_ips`; if an address has several lines the latest block date applies, a block date in the future is invalid. RESULT with `version=` and `block_list=`. Address lists: account counts for all AAA addresses (values that were empty are now filled), new columns `grund`, `konto_adressen`, `konten_norm` appended; `konten` counts unchanged. Interfaces for reading tools in README 7.3.

## v18.23 (2026-12-01)

HTML report in the ceterion layout: header with the embedded logo, colours of the ceterion palette, footer with version, rules stand and project address. Finding colours and protection (escaping, no script, Content-Security-Policy) unchanged; text report, JSON and lists unchanged.

## v18.22 (2026-12-01)

HTML report: `REPORT_HTML=1` additionally writes `<report>.html` and the anon version per run, `--html <file>` converts an existing text report. Coloured by level, findings at a glance, details expandable; every character from the report escaped, no script, Content-Security-Policy. New category `blocked_leak` in the run list and the cumulative list: every address of the red finding "block not effective", complete; not in the share file.

## v18.21 (2026-12-01)

Block not effective: an address from `ns_quickcheck.blocked_ips` that appears again on a day after its block date is a red finding, across all sources with a timestamp (access log, AAA, SSH) instead of only yellow in the dropper search. Yellow on the block day and without a block date. Entries without a date are named in the header as WARN with line numbers, plus a yellow finding; no abort. ACTION becomes at least `INVESTIGATE`. New codes `BLOCK_LEAK_RED`, `BLOCK_UNSURE_YEL`, `BLOCK_NODATE_YEL`; `TRACE_DROP_BLOCK_LEAK_YEL` is gone.

## v18.20 (2026-12-01)

Own and foreign host names: new parameter `OWN_DOMAINS`; own domains only from `OWN_DOMAINS` and `ns.conf`, never from log lines. Host names from CSP reports and responder lines that are not own are listed as an INFO (name, kind of line, count, source address); with `OWN_DOMAINS` they stay readable in the anon versions, without it the single name is still masked. Entries of earlier versions for foreign domains no longer take effect.

## v18.19 (2026-12-01)

Anonymizer after the operator run of 18.18: registrable operator domains as their own kind `reg` in the mapping table (18.18 built no rule when the name was already there as an object name), FQDN-shaped object names count, the whole name including subdomains is replaced in the dotted spelling, accounts in UPN form as a whole. Check anon reports of 18.18 and older before sharing.

## v18.18 (2026-12-01)

Injection source from the finding lines (field `Client_ip`) when the access log for that time is missing; only lines with exactly one such field count. Anonymizer: FQDNs also in the spellings with `_` or `-` instead of dots, anywhere in a line, plus names under the operator's registrable domain. Check older anon reports with injection findings before sharing.

## v18.17 (2026-12-01)

Run lock: one run per report directory, a second run ends with exit code 4 and no report; stale locks are taken over after `LOCK_MAX_MIN`. Day archives for frequent runs (`REPORT_ARCHIVE=day`, default off): report files of completed days packed into one `tar.gz` per day, checked before the originals are deleted; runs of the last `REPORT_UNPACKED_HOURS` and the cumulative lists stay unpacked.

## v18.16 (2026-11-30)

Address lists with `konten`, `konten_ok`, `fehl_ohne_konto` per AAA address (run list) and `konten_max`, `konten_ok_max` (cumulative); columns appended, old rows stay readable; for the sleeper decision of the block script (one account is never spraying). Failures without an account name no longer count as an account.

## v18.15 (2026-11-29)

Rules stand 2026-11-29 (one source comment only); documentation catch-up: example report in README 1 generated and checked, version table removed from README 1, tools table and license line in the repo READMEs, CREDITS with Zscaler and checked line counts, PLATFORM.md extended; changelogs without "Planned"; name-exclusion lint.

## v18.14 (2026-11-27)

Rules stand 2026-11-27: corrected CVE IDs of CTX697305 with `CVE_ALIAS` (comparison and JSON know old and new ID); anonymizer ignores host names shorter than four characters; script changelog as one line per version; rules archive `docs/rules-history/`; `QC_NOW` documented.

## v18.13 (2026-11-25)

`nscli` now logs in with the service account (`CLI_TARGET`, `whoami` check); up to now it ran as the internal user via `%%`. README 3.1 with command policy and acceptance test rewritten; lint.

## v18.12 (2026-11-13)

Loopback is no SSH brute-force source (INFO); core directories dated by their newest file, old cores as INFO; empty log line dropped; verdict target names the published build. `docs/releases/VALIDATED.md` (generated) instead of build numbers in the READMEs.

## v18.11 (2026-11-13)

One JSON object per open CVE; core directories up to 2 min before the boot estimate count as aftermath; crash log-line count after the window filter; comparison texts without the log-line sanitizer. Rules stand 2026-11-13: CVE identity conflict of CTX697305 documented, texts 120868/111348, conditions 111347/111349.

## v18.10 (2026-11-13)

Crash window filter effective on FreeBSD (awk without `{n}`), platform lint for it; CVE lines with a per-CVE code in the comparison; `RELEASED_<train>` for the published build; rules stand 2026-11-12b with stock hash 14.1-73.58.

## v18.9 (2026-11-12)

Rules stand 2026-11-12: CTX697305 with 28 CVEs (fix 14.1-73.57, 13.1-64.39, FIPS 73.58 and 37.293); CVE-2026-120868 without configuration condition. Script unchanged.

## v18.8 (2026-11-06)

Crash events before the window start are dropped; log stock reach from the first readable date line; test hook `QC_NOW` for fixtures with window boundaries.

## v18.7 (2026-11-06)

Windows line endings in operator files are removed while reading and reported; error messages before the catalog is loaded are readable.

## v18.6 (2026-11-06)

Profiling marks per sub-check in block 4; non-ASCII in INFO values sanitized; CSP finding text and README 15 made precise. Anonymizer token-based (independent of table size). Checks: sequence run with references for JSON, account files and cumulative lists, runtime fixture with 2,000 addresses, seven new fixtures.

## v18.5 (2026-11-05)

Anonymizer with one pattern per class (minutes to seconds), batched `anon_add`; account files without anonymized copies (`ANON_ACCOUNTS=0`, on demand `--anon <file>`); `QC_PROFILE` with start, end and duration per block, also in the JSON; bilingual config template with lint.

## v18.4 (2026-11-05)

`msg()`: endless loop on values containing `%<digit>` (URL-encoded payloads) since 18.0 fixed; placeholder cleanup only in the template (`%2527` was not preserved). Lint `msg-percent` in `release.sh`.

## v18.3 (2026-11-05)

Runtime: log cache (`LOG_CACHE_MAX_MB`), CSP block in one pass, `QC_PROFILE=1` with seconds per block, VIP fallback to `add cs vserver`.

## v18.2 (2026-11-05)

CSP reports: baseline INFO, `CSP_SCAN_LEVEL`, "to do" with the firewall search (local window, VIPs, access-log cross-check). Version rule: every change to script, rules or catalog is a new version; release notes of versions that ran are frozen.

## v18.1 (2026-11-05)

Shared addresses: addresses with many successful logons from many accounts (`AAA_SHARED_OK`, `AAA_SHARED_USERS`) are proxy, NAT or carrier; their failed attempts are reported as INFO (`aaa_shared`), account-based checks still apply. Category `trusted_aaa_sleeper`. Advice per address under sleeper and spraying rows (successes of the address, accounts without success, situations A to E). nFactor: a failure after a passed first factor of the same account is a user with a wrong password (`aaa_factor_ok`, advice F; factor lines reach the local log only with `audit logLevel ALL`). Later success: a success of the same account from the same address within `AAA_OK_WIN_LATE` (24 h) after the last failure is a user (`aaa_late_user`, advice G). Shell activity from `bash.log` (only with `SHELL_CHECK=1`, interactive TTYs, commands capped) (sessions, logon correlation, `SHELL_SUSPECT_RE`, `shell_sessions`/`shell_suspect` in RESULT), `AAA_FACTOR_LOG`. Scanner payloads in CSP reports as their own finding (`csp_scanner`, source via the CSP report path), gateway FQDN anonymized. Rules stand 2026-11-05d (`AAA_OK_RE`: one or two spaces before `Context`, `X509` diagnostic line and `AAA LOGIN REQ` requests excluded, which counted as successes since 17.28 and could rate an address as a user after a failure; on 14.1-73.49 no successes were counted before). Fixed: `msg()` before the catalog, `--anon` from pipes, accounts from success lines in the mapping table. Hit vs. proxy: "success after a failure series" needs machine rate or exactly one succeeding account; account count alone does not make a shared address a machine. Account names normalized (lower case, domain prefix). `code` per finding in the JSON is now really emitted (announced in 18.0, not written). Coverage against rotation (`coverage=partial` when the log stock does not reach the window start). Comparison with the last run: new and vanished red/yellow findings, `new=<n>`, `gone=<n>`. Account files: `_accounts.tsv` (per account, situation A to G), `_logons.tsv` (timeline), `ns_quickcheck_observed_accounts.tsv` (cumulated, events counted once) with anonymized copies; yellow for an account failing on `ACC_DAYS_MIN` days without any success. Compact `[TRUST]` block (one block, one line per address; "listed as attacker" warning once). Session secrets (`Session Key`, `NSC_*`, `SESSID`) masked. Fixtures `shared`, `shared-hit`, `nfactor`, `late`.

## v18.0 (2026-10-31)

Message catalog: all texts in `ns_quickcheck.msg.de` and `ns_quickcheck.msg.en`, `--lang de|en` and `LANG_QC`, per-key fallback to German; `code` per finding in the JSON, `lang` and `msg_sha256` in the result line; German output byte-identical to 17.44 (reference reports under `docs/testdata/reference/`, checked by `release.sh`); six places where the script parsed its own output now use data fields. Rules stand 2026-10-28e unchanged. Fixed before release from lab and operator runs on 2026-11-04: three FreeBSD sh parser crashes (patterns with quotes or parentheses in `${}`), missing `comm`, empty source detail on injection findings from responder lines; fixture `responder`, platform lints 5 and 6. Trusted list: validity shown as "valid until" or explicitly "valid without expiry", remark also on the address-list line of the original, hint on findings for expired entries.

## v17.44 (2026-10-30)

Four fixes found while cataloguing the messages for the V18 language switch: block date printed twice in the injection source list; verdict with an open SAML CVE named "Ziel: 14.1-." (variable never set, now the train's target build); dead mitigation sentence in the INVESTIGATE branch removed; `--compare` applied the whitelist to lines with a leading NEU/GEAENDERT marker, so anchored `webfile` rules did not match. Rules stand 2026-10-28e unchanged.

## v17.43 (2026-10-28)

Empty boot cores (INFO) no longer count as core evidence; no yellow block without an event.

## v17.42 (2026-10-28)

Cores: compressed files assigned to their event; directory cores `/var/core/<n>` that are empty and shortly after boot reported as INFO (`CORE_BOOT_LEVEL`), otherwise yellow; verdict sentence on mitigation only with an open CVE; rules 2026-10-28e with stock hash for 73.49. Freeze.

## v17.41 (2026-10-28)

Crashes: every event at least yellow; red for nsaaad with SAML from the second event per day, httpd with open PHP2Shell, nsppe with DTLS, three events of one process per day, the same process on three days (`ns_quickcheck_observed_crashes.tsv`), or an external request in the 120 s before (`crash_trigger`). New evidence: Apache worker crashes (`HTTPERR_CRASH_RE`), core without log line, kernel panic (`KERNEL_PANIC_RE`), memory pressure (`KERNEL_MEM_RE`), reboot without command. `crashes=` in RESULT. Rules 2026-10-28d.

## v17.40 (2026-10-28)

Pitboss process lines (`proc <name> (<pid>) SIGNALED` / `EXITED with status 0x8b`) attached to the event, signal derived from the exit status; event times taken consistently from the syslog header (local time). Rules 2026-10-28c.

## v17.39 (2026-10-28)

Process crashes: restart counter per event, core evidence as files `/var/core/<proc>-<pid>` and as directories, attached per event; rules 2026-10-28b with three more pitboss and kernel line types from the lab.

## v17.38 (2026-10-28)

Verdict names open CVEs, bulletins and target build; `vuln96` now covers CTX697096 only, new field `vuln_open`; logon summary with account per source; anonymisation masks host names from URLs and NT/DNS domains from config values.

## v17.37 (2026-10-28)

CVE table: fix build `pending` (no fix build published, every build of the train vulnerable); `rules-apply.sh` 2.5, format 2 version 1.4. Research prompt v17, rule prompt v8. Minor fixes in test logs, `docs/testdata/README.md`, runbook step 7 and `release.sh`.

## v17.36 (2026-10-27)

Rules 2026-10-28: fix builds for PHP2Shell (CTX697263, update of 27.10.) corrected to 14.1-73.49, 13.1-64.32, 14.1-FIPS 73.49, 13.1-FIPS 37.286. Rules 2026-10-23 and 2026-10-27 carried the fix builds of the SAML bulletin and wrongly reported appliances on 73.41 to 73.46 as fixed. Web file timestamps via perl, platform lint 4 against GNU awk functions; directory rules in the whitelist discouraged.

## v17.35 (2026-10-27)

`--pin-all <path>` (pin lines for all files, not only code); WORKFLOW in both languages with a section on whitelist entries with a hash per file.

## v17.34 (2026-10-27)

Whitelist with three rule forms (directory `/`, file `$`, file with pin `$@sha256=`); directory rules never cover code, file rules on code only with a pin. `--pin <path>` generates pin lines. Web files listed with modification time, grouped from 20 per directory. README section 15 whitelist howto as five steps, new template.

## v17.33 (2026-10-27)

Anonymiser: accounts shorter than 3 characters and reserved report words no longer enter the mapping table (an account `info` had turned `[INFO]` into `[userNNN]`). Web files classified across all changed files; executables never classed as theme customisation. Whitelist hash pin, probing time span in chronological order, fixture `aaa-dup`.

## v17.32 (2026-10-27)

Self-hits removed: `nsprofmon_mgmt.pl` lines (CPU snapshots containing the quickcheck's own grep and perl command lines) are checked only against `SUSPECT_PROC_RE`; identical lines from `ns.log` and `messages` count once, so block 4 shows fewer hits than 17.31. Process crashes as events per process and PID; anonymised address lists and share file `_share.tsv` for submission to ceterion. Rules 2026-10-27.

## v17.31 (2026-10-27)

Trust list `ns_quickcheck.trusted_ips` (`--trusted`): trusted addresses count as internal for management, SSH and logon failures and appear as blue `[TRUST]` without verdict effect; impact findings stay red. Footer with tool, version, rules and source (`FOOTER=1` default), `source_url` in JSON. Fixture `trusted`.

## v17.30 (2026-10-23)

CTX697263 (PHP2Shell, CVE-2026-109618 and 109619 in the management portal), rules 2026-10-23. Script: `vuln63` in RESULT; block 2 shows management addresses and the Citrix mitigation (DENY ACLs on ports 80/443, `MGMT_ACL_RE`); block 4b checks PHP memory and fatal patterns also in `admin_ui` (`HTTPERR_PHP_ANOMALY_RE`, threshold `PHP_ANOMALY_MIN`): INFO on a fixed build, yellow on a vulnerable one, red with a new PHP file in the window (block 5). Heuristic, no published signature. Test log `httperror-php.log`, fixture `php2shell`. Existing checks unchanged.

## v17.29 (2026-10-21)

First release after the withdrawn v15.1; rules 2026-10-22b. The individual steps 17.0 to 17.29 are listed in the script header, the release notes in `docs/releases/`.

**Rule file and provenance**
- Rule file format 2: every indicator line carries source, publication date, location at the original author and rules state; lines without a location are inactive. Binding description `docs/rules-format-2.md`, lint in `rules-apply.sh` and `release.sh`
- Provenance log `ns_quickcheck.rules.provenance.csv/.md`, generated from the rule file at every release
- Rules 2026-10-20: attested values only (111 indicators, 40 CVE rows); third-party compilations count as a reference, not as a source
- Values from third-party blocks of a community checker removed (see rule changelog 2026-10-19); new `CREDITS.md`, README section Credits

**Operator custom file**
- `ns_quickcheck.rules.custom` next to the rule file, loaded additively, never distributed, kept on update; IOC block and CVE block; identical lines count once, differing lines both, the stricter result applies; header line and RESULT (`custom`, `custom_sha256`, `cve_custom`, `cve_conflict`)
- `docs/rules-apply.sh` 2.3: `<target> <patch>` backs up as `<target>.bak_<state>` and updates in place; duplicates, locations and CVE rows checked; notice on deviation from the rule file
- WORKFLOW in both languages rewritten: the operator maintains indicators and fix builds in the custom file

**Reports, anonymisation, addresses**
- The terminal shows everything that goes into the report; `--brief` for the short version
- Anonymised version per run (`_anon.txt`, `_anon.json`, file name with substitute host) based on the mapping table `ns_quickcheck.anon.<host>.map`: addresses, hosts, users, domains, object names, themes; `--anon <file>` for log extracts
- 17.12: `--anon` also for `ns.conf`: secrets behind secret parameters, password hashes and SNMP communities become `***` without a table entry; FQDNs, certificate files, DN components and server names go into the mapping table; comment lines reduced
- Address list per run (`_ips.tsv`, `observed_ips` in JSON) and cumulative per appliance (`ns_quickcheck_observed_ips.tsv`)
- JSON per finding `text` and `details`, `mitigation_hits`
- Explanation lines per finding; 17.17: finding blocks with fixed labels (when, result, download host or address with block list, rule file and address list, source, to do) for injection, dropper requests and web files; before RESULT the addresses of this run with status against the inventory and the block list; source shown on a payload path hit

**Assessment**
- 17.16: block list in the format `address ; since ; remark`, finding text "blocked from DATE", remark only in the original report; date routine in perl (BWK awk has no intervals, platform lint 3), an undeterminable date reads "coverage not verifiable"
- 17.15: block list accepts lines with two or more fields (where as free text, date optional), reports skipped lines; fix: comment reduction of the ns.conf anonymisation deleted the header line of the anon reports
- 17.13: operator block list `ns_quickcheck.blocked_ips` plus ACLs of the appliance; findings for blocked addresses before the block date become ORANGE "covered" instead of red, requests after the block date YELLOW "block not effective", active connections stay red; address lists with a blocked column, RESULT `orange=` and `blocked_seen=`, JSON list `orange`; fixture `blocked`
- 17.11: dropper block detects dropper searches (more than two different package names from one address, or command characters in the query string) and reports red instead of yellow; detail lists complete in terminal and report, `DETAIL_MAX` in the config limits them if needed
- Verdict vocabulary `OK`, `UPDATE`, `INVESTIGATE`, `FORENSICS_FIRST`
- Fix: SAML-dependent CVE (CVE-2026-107406) did not set `vuln79`; fix: `EOL_RELEASES` was never evaluated; fix: IP indicators matched as substrings; `OUTRE` with boundaries

**Operation**
- Fix 17.10: BSD sed does not know `\t`; the cumulative address list stayed empty on the appliance, "vulnerable" lines were missing in JSON. Switched to awk and printf, platform lint 2 against it
- Working directory `$BASE_DIR/tmp` instead of `/tmp` (the root file system ran full with `--compare`), space check, configurable `WORK_BASE`
- Options that take a value abort with exit 3 when the value is missing
- Fixture gate checks RESULT fields; fixtures `eol` and `custom`; test logs in the real httpaccess format and a negative test

**Documentation**
- README rewritten (quick start, verdict decision table, options, security considerations, FAQ, glossary); unversioned file names in the repository, versions in the file header; rule changelog starts with the first published rules state

## v15.1 (2026-10-19, release withdrawn; reason see rule changelog, entry 2026-10-19)

First public release. Script V15.1 (validated on 14.1-73.41 and 14.1-73.46), rules 2026-10-16b.

- 15.1: httpd.conf with an mtime away from boot time is red only if its content has a finding (alias into gateway paths, PHP handler or flags); otherwise yellow with a hint to installation or upgrade. False positive in the acceptance run on 19.10. on the fresh 14.1-73.46 from 14.10.: `installns` had written httpd.conf at 10:38, the file is not regenerated at every boot, the content was clean, the verdict was nevertheless FORENSICS_FIRST
- Rule file: all eight CVEs from CTX697096 with conditions in the bulletin wording, CTX697174, CTX697191; 153 addresses, 19 domains, 38 hashes, payload paths from Unit 42, CERT-EU, LevelBlue, watchTowr, SOCRadar, a community checker (MIT, no longer used since 2026-10-19) and cisagov/SIGMA_Rules 261399 r1; prepared variables `SCANNER_IP_RE` and `PAYLOAD_HASHES` for V16
- Tests: `docs/release.sh` with platform lint, 29 test log expectations, two fixtures (clean, compromised); provenance per test line in `docs/testlogs/herkunft.md`
- Known gaps (V16): `--anon`, `HTTPD_SUSPECT_RE`, `BACKDOOR_USER_RE` (`sec_monitor` still hard-coded in the script), evaluation of `SCANNER_IP_RE` and `PAYLOAD_HASHES`, port ranges for listeners, content check of web files; snapshot and collector follow as separate repositories

## 2026-10-16 - rules 2026-10-16 to 2026-10-16b, research prompt v11 to v13, release package

- Rules 2026-10-16: payload paths `ns_helper`, `.ns_helper`, `/tmp/.p` (Huntback, via community)
- Rules 2026-10-16b: cisagov/SIGMA_Rules republished the rule on 13.10. as 261399 r1 (modified 2026-10-07); 209 keywords compared, new: 4 hashes, 7 paths, dropper `nsgtrust.deb`
- Research prompt v11 to v13 (guards against invented fetches, fork pinned to a commit, KEV fallback, updated Sigma URL, status list, sort check against dateReleased); frozen after v13, acceptance per step 5a2
- Validation log in the prompt document: runs with Claude Opus (v2 to v7), ChatGPT (v8, v9), ChatGPT Astra (v10), Gemini (v10, entirely fabricated), incognito reviews
- `docs/git-init.sh` removed; `docs/release-notes_v15.0.md`; changelog gap text for the appliance run on 20.10.

## 2026-10-15 - rules 2026-10-15 to 2026-10-15e, research prompt v5 to v10, rules-apply 1.2, community diff

- Rules 2026-10-15 to 15e: Unit 42 addresses and dropper names; CERT-EU, LevelBlue, watchTowr, SOCRadar post-exploitation paths, C2, listener `walk`; CVE-2026-88773 to 88777 as table rows with bulletin conditions; community checker read directly (MIT, no longer used since 2026-10-19); conditions of 88774, 88776 and 88777 corrected to the wording of CTX697096
- First attested log line in the test set (CERT-EU), test log expectations at 29
- Research prompt v5 to v10 (mandatory URLs, fetch evidence, fetched content treated as data, KEV via cisagov/kev-data, two model roles)
- `NOTICE`: community checker as source of the lists with licence and copyright (no longer used since 2026-10-19)
- WORKFLOW step 6b (new community version; dropped since v15)

## 2026-10-14 - operator workflow

- `WORKFLOW.de.md` / `WORKFLOW.md`: seven-step operator workflow from a new bulletin to a distributed rule file, written for admins without repository experience.
- `docs/rules-apply.sh`: applies an AI-produced patch additively (append only, unknown variables rejected) and runs syntax, prefix and test-log checks; `rules-prefix-check.sh` now prints a success line and a help pointer.
- Rule prompt v7: phase 0 fetches and extracts the bulletin into a table with quotes, output B is a patch for `rules-apply.sh`, at most three questions with defaults, bundle input only as a special case with the data-protection rule. README v21.

## 2026-10-14 - docs

- Research prompt v3: SigmaHQ and signature-base rule diffs, VirusTotal hash lookups, field sources, impact-based source rule inside the prompt. README v20: VirusTotal lookup with upload prohibition in the runbook; "customer" replaced by "operator" throughout. Issue templates bilingual; contact links removed from config.yml (GitHub does not render mailto links).

## 2026-10-14 - v15.0

- `SECURITY.md`, issue templates (false positive, missed indicator) and contact addresses added; v15.0 validated on 14.1-73.46 (lab, online).
- v14.0 validated on 14.1-73.46 (lab, online and offline). Fix: the hash-match branch called an undefined output function (since 12.0, visible only on a build with a stock hash). `docs/release.sh` now lints output calls against defined functions.

## 2026-10-14 - v14.0, rules 2026-10-14b

- v13.0 validated on NetScaler 14.1-73.46 (fresh lab install): fixtures clean and compromised, online run, no crash.
- Lab finding: `ns_monuploadd_err.pl` is invoked by the daemon `/netscaler/monuploadd` (pitboss-watched), not by cron. v14.0 rates the parent in three tiers (daemon info, cron yellow, other red) and flags shell or downloader children of the script as red. Rules 2026-10-14b add `SUSPECT_PROC_PARENT_OK_RE`, `SUSPECT_PROC_CHILD_RE` and the first stock hash (`ns_monuploadd_err.pl`, 14.1-73.46).

## 2026-10-14 - v13.0

- `ns_quickcheck.conf` and `ns_quickcheck.whitelist` ship as `.example` templates so an update cannot overwrite operator files; update means script and rules only. Rule changelog carries the SHA-256 of 2026-10-14.
- Fix: SIGSEGV of the NetScaler shell in block 5 (brace group inside a command substitution in the system-user check, present since 10.0 and never run on an appliance). Lint added to `docs/release.sh`; platform rule extended. Found by running the fixtures on an appliance.

## 2026-10-14 - v12.0, rules 2026-10-14

- Fixtures `docs/testdata/fixtures/clean` and `compromised` with expected verdicts; `docs/release.sh` runs them after `--testlog`. README 4.1 lists an example per option with the standard path. Dropper-path check moved after injection detection so the red tier applies.
- Rules 2026-10-14 from the CISA SIGMA rule CMA_SIGMA_Citrix_CVE_2026_8871 (2026-09-29), Sygnia and Unit 42: `b64decode`, `INDEX:`, `c88771.json`, new `SUSPECT_PROC_RE`, `DROPPER_PATH_RE`, `STOCK_HASH_FILES`/`STOCK_FILE_HASHES`; note on the eight CVEs of CTX697096.
- v12.0: process check with parent (`cron` yellow, otherwise red), dropper-path requests per source IP (yellow, red with injection), system file hashes (info until a stock value exists). Principle: sensitivity over specificity, uncertain stock states reported yellow with reason.
- Test logs extended (CISA, Unit 42, Sygnia lines; name edge cases in `clean.log`; `admin-audit.log`), `--testlog` now covers `DROPPER_PATH_RE` and `SUSPECT_PROC_RE`: 29 PASS.
- Copyright notice unified to `Copyright 2026 ceterion AG`, author named in NOTICE; NOTICE lists indicator sources and states that no third-party code was used. Rule changelog carries SHA-256 for all archived states.

## 2026-10-13 - v11.0, rules 2026-10-09d

- `--testlog`: checks the rule file's log patterns against `docs/testlogs/` and `expected.txt` (PASS/FAIL, exit code). Mandatory before every rule change; `docs/release.sh` runs it.
- `docs/testlogs/`: one file per CVE, `clean.log` as false-positive test, `expected.txt`, `herkunft.md` with provenance per line (constructed lines marked, to be replaced by reported or lab lines).
- Prompts: research v2 asks for verbatim log lines with source; rules v6 requires a test line and an expectation per pattern.

Releases: tag `v<major>.<minor>` for the script, `rules-<date>` for the rule file (convention until 2026-10-19; since then script tags only, the rules state is recorded with SHA-256 in the rule changelog). Details per change in the script header and in `ns_quickcheck.rules.changelog.md`.

## 2026-10-09 - v10.0, rules 2026-10-09d (repository split, not published)

- `ns_quickcheck.sh` as unversioned copy of `ns_quickcheck_V10.sh` for operational use, kept in sync by `docs/release.sh`; rules 2026-10-09d allow the unversioned name in `ALLOWED_CRON_RE`. Documentation and prompts stay versioned only.
- Repository `netscaler-quickcheck` split out of the NetScaler Integrity Baseline; snapshot and collector follow separately.
- README v13: related repositories with function, status, roadmap and interfaces; optional CLI layer without snapshot; source rule for secondary indicators.
- Rules 2026-10-09c: provenance of community indicators marked as secondary source; 2026-10-09b: `72.5.65.111`, `v5v.in`; 2026-10-09: CTX697191 / CVE-2026-107406 with role-dependent fix builds (SP from 73.37/64.23, IdP from 73.46/64.29).
- Prompt v5 and README 7.1: source rule by impact of a wrong entry (bulletin only for builds and CVE rows; observed-line sources for log patterns; secondary sources allowed for paths, hashes, addresses, domains). Research prompt v1.
- `docs/rules-prefix-check.sh` replaces the earlier, incorrect prefix check command.

## 2026-10-08 - v10.0 (unreleased)

- 10.0: findings of an acceptance run on a production appliance: password hashes in the `ns.conf.0` diff masked, `CLI_USER` automatically allowed as service user, whitelist type `mitigation:`, `--compare cron`. Rules 2026-10-08e operator-neutral.
- 5.0 to 8.0 (lab, 14.1): NetScaler sh crash on `$( { ...; } | ... )` fixed; 14.1 stock states (PHP handler, listeners, aliases, shell audit, profiler lines) as rules instead of findings; burst rule for web files; alias check by target.
- 3.0 and 4.0: CVE table in the rule file, `ns.conf.0` diff, hit-counter deltas, script and rules hash, `--ki-bundle` with anonymisation and self-check.
- 2.0: config layering, report as text and JSON, whitelist, time-zone matching, `--compare`, outbound connections, HA peer hint.

## 2026-10-06 - 1.0

- First version: six blocks, online and offline mode, rule file, defanged output, RESULT line, verdict with action text.
