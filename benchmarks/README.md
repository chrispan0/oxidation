# Benchmarks

Raw measurements, kept in tree on purpose: published numbers must
be checkable against the logs that produced them, including runs
where Oxidation loses. Do not delete logs to tidy the repo; add a
new dated directory instead and summarize it in
[docs/benchmarks.md](../docs/benchmarks.md).

- `pure-vs-debian/` — Pure against Debian 13, same VM shape,
  dated runs with method and caveats.
- `vm-compare/` — legacy appliance against Debian, Fedora, Ubuntu
  and AlmaLinux. `results/<date>/` holds summaries plus `logs/`
  with the raw serial and probe output for every boot.

Scope matters: these are specific proof images on specific hosts,
not general speed claims. The honest-claims rule in
[CONTRIBUTING.md](../CONTRIBUTING.md) applies to every number
quoted from here.
