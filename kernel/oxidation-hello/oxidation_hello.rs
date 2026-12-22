// SPDX-License-Identifier: GPL-2.0
//! Oxidation hello Rust kernel module (out-of-tree skeleton).
//!
//! Targets the upstream `kernel` crate API as of the 6.12 series (the
//! AlmaLinux 10 kernel base). It only builds against a kernel tree that
//! was itself built with `CONFIG_RUST=y` and the same rustc version;
//! see `kernel/README.md` for why the stock AlmaLinux kernel cannot
//! build or load it.

use kernel::prelude::*;

module! {
    type: OxidationHello,
    name: "oxidation_hello",
    author: "Oxidation OS",
    description: "Rust module skeleton",
    license: "GPL",
}

struct OxidationHello;

impl kernel::Module for OxidationHello {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        pr_info!("oxidation_hello: Rust in kernel\n");
        Ok(Self)
    }
}

impl Drop for OxidationHello {
    fn drop(&mut self) {
        pr_info!("oxidation_hello: bye\n");
    }
}
