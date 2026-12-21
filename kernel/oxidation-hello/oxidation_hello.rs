// SPDX-License-Identifier: GPL-2.0
//! Oxidation hello Rust kernel module (out-of-tree skeleton, upstream kernel crate API).
use kernel::prelude::*;
module! { type: OxidationHello, name: "oxidation_hello", author: "Oxidation OS", description: "Rust module skeleton", license: "GPL" }
struct OxidationHello;
impl kernel::Module for OxidationHello {
    fn init(_m: &'static ThisModule) -> Result<Self> { pr_info!("oxidation_hello: Rust in kernel\n"); Ok(Self) }
}
impl Drop for OxidationHello { fn drop(&mut self) { pr_info!("oxidation_hello: bye\n"); } }
