# oxidation-log

`oxidation-log` is a journal viewer for Oxidation OS. It reads journalctl
output from a pipe or file. With terminal stdin and no file, it asks
journalctl for the last 50 entries. Use `--file -` to read stdin explicitly.

```sh
journalctl -o json --no-pager | oxidation-log --unit sshd.service
journalctl -o export --no-pager > journal.export
oxidation-log --file journal.export --format export --output json
oxidation-log --follow --unit sshd.service --priority warning --since -30m
oxidation-log --file journal.export --since 2024-02-29 --until 2024-03-01T00:00:00Z --grep 'Link down' -n 10
```

## Input and output

The viewer accepts journalctl JSON objects, one per line, and the journalctl
export stream, including length-prefixed binary fields. The first non-whitespace
byte selects JSON when it is `{` and export otherwise. Use `--format json`
or `--format export` to set the format explicitly for a file or stdin.
Binary messages are decoded as UTF-8 with replacement characters for invalid
bytes. Skipped malformed records are counted on stderr.

Text output shows the UTC timestamp, priority, unit or syslog identifier, PID
when available, and message. Line breaks in messages are preserved.
`--output json` emits normalized JSON lines using journal field names.

## Filters and time

Repeat `--unit` to match any listed unit or syslog identifier exactly.
`--priority` (or `-p`) accepts 0–7 or `emerg`, `alert`, `crit`, `err`,
`warning`, `notice`, `info`, or `debug`. It keeps that priority and all
more urgent entries. `--grep` matches a case-sensitive message substring.
`--lines N` (or `-n N`) keeps the last N matches, with 0 keeping all.

Time bounds are inclusive. Use Unix seconds as an integer, `YYYY-MM-DD`
(midnight UTC), or `YYYY-MM-DDTHH:MM:SS` with an optional trailing `Z`.
Date and time input and displayed timestamps use UTC. Relative offsets
such as `-90s`, `-30m`, `-2h`, and `-1d` are measured from startup.

## Color

Text output uses Rust (`#C75124`) for priorities 0–4, with bold for 0–3,
and Verdigris (`#2E8B7A`) for priorities 5–6. Debug and timestamps are dim.
Color is enabled for terminal stdout, disabled by `--no-color`, a non-empty
`NO_COLOR` value, or `TERM=dumb`, and forced by `--color` even when
`NO_COLOR` is set. JSON output is plain.

## Limits

The crate uses the Rust standard library and has no external dependencies.
It has no support for reading binary `.journal` files directly or seeking
by journal cursor. Export input is read into memory before parsing.
Follow mode (`-f`) runs `journalctl` as a subprocess
and streams its JSON output. Follow mode ignores `--lines` and requires
`--file` to be omitted.
