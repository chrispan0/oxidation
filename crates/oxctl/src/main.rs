fn main(){let a:Vec<String>=std::env::args().skip(1).collect();
 match a.first().map(|s|s.as_str()){
  Some("status")=>{let h=std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
   let u=std::fs::read_to_string("/proc/uptime").unwrap_or_default();
   println!("host={} uptime={}",h.trim(),u.split_whitespace().next().unwrap_or("?"));}
  Some("update")=>println!("oxctl update: staged atomic update stub (bootc upgrade + health-check rollback)"),
  Some("rollback")=>println!("oxctl rollback: bootc rollback stub"),
  Some("doctor")=>println!("oxctl doctor: SELinux enforcing? SecureBoot/TPM? failed units? AVCs? (stub checks)"),
  Some("metrics")=>println!("oxctl metrics: observability stub (prometheus/node-exporter style)"),
  _=>println!("oxctl <status|service|log|update|rollback|doctor|metrics|net|disk|user>")}}
