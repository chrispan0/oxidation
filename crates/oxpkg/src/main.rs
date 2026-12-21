fn main(){let a:Vec<String>=std::env::args().skip(1).collect();
 match a.first().map(|s|s.as_str()){Some("list")=>println!("oxpkg: no packages (staging DB empty)"),
 Some("verify")=>println!("oxpkg verify: signature/SBOM verification stub"),
 Some("install")|Some("remove")|Some("upgrade")=>{eprintln!("not implemented: immutable rootfs, packages go in image via bootc");std::process::exit(1);}
 _=>println!("oxpkg <list|info|query|verify|provides|requires>  # RPM-compat staging")}}
