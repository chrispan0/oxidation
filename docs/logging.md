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

## Statistics

`--stats` prints a summary after applying the filters and the `--lines` limit.
It reports the total, counts for priorities present in the matches, and up to
10 units ordered by descending count and then by name. An entry without a unit
uses its syslog identifier if available. Entries with neither field still
count toward the total and priority counts.

The earliest and latest timestamps use only entries that have a timestamp.
Text shows the bounds in UTC. With `--output json`, the summary is one object
with `total`, `priorities` (counts keyed by priority name), `top_units` (an array
of objects with `unit` and `count`), and `earliest_us` and `latest_us` (integer
microseconds since the Unix epoch). Both formats omit the bounds when no
matched entry has a timestamp. Combining `--stats` with `--follow` exits with
status 2.

```sh
oxidation-log --file journal.export --stats -p warning -n 100 --output json
```

## Filters and time

Repeat `--unit` to match any listed unit or syslog identifier exactly.
`--priority` (or `-p`) accepts 0–7 or `emerg`, `alert`, `crit`, `err`,
`warning`, `notice`, `info`, or `debug`. It keeps that priority and all
more urgent entries. `--grep PATTERN` matches a literal substring of the
message, applied client-side. It is not a regex, so `.` and `*` match
themselves. Matching is case-sensitive unless `--grep-ignore-case` is given
(which requires `--grep`). An empty pattern is rejected.
`--lines N` (or `-n N`) keeps the last N matches, with 0 keeping all.

```sh
oxidation-log --grep 'Link down' --grep-ignore-case --unit sshd -p warning -n 20
oxidation-log -f --grep 'denied' --unit sshd --since -1h
oxidation-log -f --output json | head -n 5   # closing the pipe exits 0
```

`--follow` composes with `--grep`, `--unit`, `--priority` and `--since`; the
unit, priority and since filters are also passed to `journalctl` as separate
argv entries (no shell), and `--grep` is applied to its streamed output.
Output is flushed per entry. Ctrl-C and a closed output pipe end the command
without a panic; a closed pipe exits 0.

Time bounds are inclusive. Use Unix seconds as an integer, `YYYY-MM-DD`
(midnight UTC), or `YYYY-MM-DDTHH:MM:SS` with an optional trailing `Z`.
Date and time input and displayed timestamps use UTC. Relative offsets
such as `-90s`, `-30m`, `-2h`, and `-1d` are measured from startup.
`--since` and `--until` are validated by `oxidation-log`: empty values,
control characters, and journalctl words such as `yesterday` are rejected.
Only a normalized `@SECONDS` value reaches `journalctl`, as one argv entry.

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
and streams its JSON output, flushing after each entry. Follow mode ignores
`--lines` and requires `--file` to be omitted. A closed output pipe (`| head`)
ends the program with exit status 0 and stops `journalctl`. Ctrl-C ends it
without a backtrace. Unlike `journalctl`, relative `--since` values such as
`-30m` use the viewer's clock at startup. The journalctl-style words
`yesterday` and `now` are not accepted.
