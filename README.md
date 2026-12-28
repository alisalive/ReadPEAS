# readpeas

feed it a LinPEAS dump, get back the one privesc command most likely to work. offline.

for CTF / OSCP / HTB / THM where internet and AI tools are not allowed. it does not run
linpeas and it never executes anything. you paste the command yourself.

v1.0.0 is the Rust rewrite of alisalive/ReadPEAS. Python is gone. the old version was the
reference (the golden outputs in tests/golden/ were regenerated for the v2 fields). one binary,
no network.

## usage

    readpeas <file> [--ip IP] [--port PORT] [--tldr | --top | --all]

    (default)        only the single best paste-ready command
    --tldr           only that command, nothing else (pipe friendly)
    --top            up to 3 best findings, compact
    --all            every finding, fully decorated
    --only SEVERITY  filter --all: critical, high, info
    --certainty TIER only certain | conditional | needs-check
    -o FORMAT        terminal (default) | json | markdown | sarif
    --redact         mask credentials / passwords in all output
    --diff PREV.json compare with an old -o json run: new / resolved / persisting
    --fail-on LEVEL  exit 3 if anything is >= critical|high|medium|low
    --ip / --port    replace LHOST / LPORT in generated commands

## what it reads

30 modules: sudo rules, doas rules, suid / sgid, capabilities, writable sensitive files,
kernel exploits, sudo version CVEs, credentials, cron, path, docker, services ... every finding
gets a certainty tier:

- certain - runnable now
- conditional - needs a trigger or a second step
- needs-check - version or heuristic

ranking is (certainty, severity, module). a certain sudo rule outranks a version-guessed kernel
CRITICAL. that order is the point of the tool.

## what v1.0.0 adds over the plain port

- sudoers args are parsed. `(root) NOPASSWD: /usr/bin/vim /var/www/x` no longer shows
  `sudo vim -c ':shell'` as certainly runnable. the rule's arg pattern is parsed (glob * works)
  and GTFOBins commands are filtered to the ones that fit. interactive binaries (vim, ed, less,
  python ...) keep their commands with a "restricts arguments, interactive escape may still
  work" note and drop to needs-check. non-interactive ones (tar -xf /tmp/a.tar) go to INFO with
  an explanation instead of a false TRY FIRST.
- sudo version CVEs without exploit-suggester tags: CVE-2021-3156 (Baron Samedit),
  CVE-2019-14287 (-u#-1 bypass), CVE-2023-22809 (sudoedit EDITOR args). vulnerable ranges,
  verify command, PoC pointers. version-only match = needs-check + distro backport caveat.
  duplicates already printed by exploit-suggester are dropped.
- doas.conf permit rules mapped through GTFOBins with the same arg filter. ALL -> `doas -u root
  /bin/sh`.
- world-readable /etc/shadow -> john / hashcat path.
- writable /etc/ld.so.preload, /etc/ld.so.conf(.d), /etc/sudoers.d, /root/.bashrc,
  /root/.profile, with the command to abuse each.
- sgid interpreters = low / needs-check. pkexec suid note -> `pkexec --version` (pwnkit check).
  overlayfs CVE-2023-0386 and CVE-2021-3493.
- capabilities get an effect line: what the cap actually gives you (cap_dac_override -> read
  /etc/shadow, write /etc/passwd; cap_sys_ptrace -> inject a root process). dac caps without a
  direct shell command get a note instead of a bare HIGH.
- every finding gets mitre_attack (T1548.003, T1548.001, T1068 ...) and a generic CIS v8 line.
- verify: a safe confirmation command where it makes sense (sudoedit -s Y, pkexec --version,
  unshare -rm true, ls -l <file>, cat /etc/shadow | head -3).
- gtfobins snapshot provenance in data/gtfobins_meta.json (426 entries, offline).
- coverage: how many linpeas sections were parsed and which of the 30 modules matched. a dump
  with no section headers is flagged as truncated.
- --redact masks credential passwords and every occurrence of them in commands, notes, context
  and verify, across terminal / json / markdown / sarif. off by default - the loot is the point
  on an exam box, turn it on before sharing.
- --diff, sarif 2.1.0, --fail-on. json schema v2: schema_version, tool_version, coverage,
  gtfobins, per finding certainty / effect / verify / mitre_attack / cis_control, diff.
- terminal output strips control characters. a hostile dump cannot inject ansi / osc sequences.

## build

    PATH="/c/msys64/mingw64/bin:$PATH" cargo build --release

2.5 MB binary. 20x --all over the biggest sample (vulnbox) takes ~0.8 s.

## tests

    cargo test

130 tests, debug and release: 90 unit, 12 cli, 4 regression, 6 v2 upgrade, 17 module units,
1 golden snapshot over all 42 samples. clippy clean.
