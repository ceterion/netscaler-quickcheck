# Platform notes: NetScaler /bin/sh

Deutsch mit allen Details: [PLATFORM.de.md](PLATFORM.de.md).

- The NetScaler `/bin/sh` (FreeBSD-based, 13.1 and 14.1) crashes with a segmentation fault on any brace group inside a command substitution: `$( { ...; } | ... )`, `$(a | { ...; } | b)`. Never write that construct; `docs/release.sh` lints for it.
- The same `sh` crashes while parsing when a top-level command starts with a brace group followed by a pipe: `{ a; b; } | sort` at the beginning of a line. Inside an `if` block or a function the same form runs. Found with quickcheck 18.25 on an appliance run (2026-12-02), confirmed with `sh -n`. Write the commands one after another into an intermediate file; `docs/release.sh` lints for a brace group at the start of a line.
- After copying a new script to an appliance, run `sh -n ns_quickcheck.sh; echo $?` first: it parses without executing, 0 is good, 139 is a parser crash.
- The FreeBSD `awk` (BWK) does not support interval expressions `{n,m}` in regular expressions; `[0-9]{1,2}` never matches. Use `+`, `*`, `?` or spelled-out repetitions in awk, and perl for date parsing; `docs/release.sh` lints for it. Intervals are fine in `grep -E` and perl.
- The FreeBSD `sed` does not understand `\t` in patterns or replacements (it writes a literal `t`); GNU sed on a workstation hides this. Produce tabs with `awk` or `printf`, never with `sed`; `docs/release.sh` lints for it.
- Only POSIX sh, FreeBSD `awk`, `grep -E`, `sed`, `perl` and the tools listed in the README, section 10, are used. No bashisms, no process substitution, no GNU regex extensions.
- `/tmp` sits on the small root file system; all temporary work goes to `$BASE_DIR/tmp` (default `/var/nssnapshot/tmp`).
- `nscli -U 127.0.0.1:user:password` exposes the password in the process list for the duration of the command; use a read-only service user, never nsroot.
- The rules file is sourced by the shell; the custom file is only parsed line by line. Both must be mode 600 and not group/world-writable, or they are refused.
- No quotes inside `${...}` expansions, no backslash line continuations and no multi-line awk programs on the command line: all three crashed the NetScaler `sh` in November 2026 runs (quickcheck 18.0 parser crashes, quickcheck-block 1.3). Write awk programs into a variable or a file, and split long commands into steps with intermediate files. `docs/release.sh` lints for the first two.
- `nscli` logs in with the target `127.0.0.1` (or the NSIP) and the service account; the target `%%` runs nscli as the appliance's internal user and leaves the account unused. `docs/release.sh` rejects `%%`.
- `sh -x` traces and core files of a crashed `sh` contain the CLI password when the script ran with the CLI layer on; treat them like the secret file.
