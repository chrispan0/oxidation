# Oxidation kernel track
EL10 kernel + Rust subsystem. Build: install kernel-devel matching target,
`make LLVM=1 rustavailable` to check rustc/bindgen, apply config.fragment,
build modules with `make LLVM=1 M=kernel/oxidation-hello modules`.
Full kernel rebuild is CI-only (disk/time); laptop does syntax/module checks.
