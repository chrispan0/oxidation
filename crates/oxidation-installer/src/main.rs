fn main(){let a:Vec<String>=std::env::args().skip(1).collect();
 if a.iter().any(|x|x=="--check"){println!("installer check: disks via /sys/block stub; UEFI/TPM/SecureBoot probe stub");return;}
 if a.iter().any(|x|x=="--dry-run"){println!("plan: partition EFI+/boot/root(immutable) -> bootc install -> cloud-init/Ignition -> first-boot wizard");return;}
 println!("Oxidation installer (staging TUI stub). Use --check or --dry-run.");}
