fn main(){let a:Vec<String>=std::env::args().skip(1).collect();
 if a.iter().any(|x|x=="--check"||x=="--list"||x=="--dry-run"){println!("oxidation-init: service dir check stub (systemd is PID1 in MVP)");return;}
 println!("oxidation-init stub: not PID1 yet; use systemd. See docs/architecture.md");}
