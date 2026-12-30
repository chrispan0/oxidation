//! `host`: one-line DNS answers, BIND-compatible surface for the
//! common forms. Same in-tree stub resolver as `nslookup`
//! (`oxidation_net::dns`); `/etc/hosts` is never consulted, as
//! with BIND. Default queries are A, AAAA and MX (what BIND
//! `host` asks); an IP literal is a PTR query. Divergences,
//! stated: the server argument must be an IP literal (optionally
//! `ip#port`), `-a`/`-v` verbose dig-style output is refused by
//! name (use `nslookup -type=`), and failures exit 1.

use std::net::{IpAddr, SocketAddr};

use oxidation_net::dns::{RData, Record, RecordType, Resolver};

use crate::resolv::{entropy, load_resolv_conf};

const USAGE: &str = "Usage: host [-t type] name [server]\n\nLook up name in DNS (default: A, AAAA and MX; an IP literal\nqueries PTR). type is one of A, AAAA, CNAME, NS, MX, TXT, SOA,\nPTR, SRV. server is an IP literal, optionally ip#port; default\nis the first nameserver in /etc/resolv.conf.\n";

fn parse_type(value: &str) -> Option<RecordType> {
    Some(match value.to_ascii_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::Aaaa,
        "CNAME" => RecordType::Cname,
        "NS" => RecordType::Ns,
        "MX" => RecordType::Mx,
        "TXT" => RecordType::Txt,
        "SOA" => RecordType::Soa,
        "PTR" => RecordType::Ptr,
        "SRV" => RecordType::Srv,
        _ => return None,
    })
}

fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut name = String::new();
            for byte in v6.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

fn parse_server(value: &str) -> Option<SocketAddr> {
    if let Some((ip, port)) = value.rsplit_once('#') {
        let ip: IpAddr = ip.parse().ok()?;
        let port: u16 = port.parse().ok()?;
        return Some(SocketAddr::new(ip, port));
    }
    value
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 53))
}

/// One BIND-`host`-shaped line per record. `query` is the name
/// the operator typed, which is what BIND prints on the left.
fn render(query: &str, record: &Record) -> String {
    match &record.data {
        RData::A(ip) => format!("{query} has address {ip}"),
        RData::Aaaa(ip) => format!("{query} has IPv6 address {ip}"),
        RData::Mx {
            preference,
            exchange,
        } => format!("{query} mail is handled by {preference} {exchange}."),
        RData::Name(target) => match record.record_type {
            RecordType::Ptr => {
                format!("{} domain name pointer {target}.", reverse_name_of(query))
            }
            RecordType::Ns => format!("{query} name server {target}."),
            RecordType::Cname => format!("{query} is an alias for {target}."),
            _ => format!("{query} has {} {target}.", type_label(record.record_type)),
        },
        RData::Txt(strings) => {
            format!("{query} descriptive text \"{}\"", strings.join(" "))
        }
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => format!("{query} has SRV record {priority} {weight} {port} {target}."),
        RData::Soa { minimum_ttl } => {
            format!("{query} has SOA record (minimum ttl {minimum_ttl})")
        }
        RData::Unknown(_) => {
            format!(
                "{query} has {} record (undecoded)",
                type_label(record.record_type)
            )
        }
    }
}

fn reverse_name_of(query: &str) -> String {
    match query.parse::<IpAddr>() {
        Ok(ip) => reverse_name(ip),
        Err(_) => query.to_string(),
    }
}

fn type_label(record_type: RecordType) -> &'static str {
    match record_type {
        RecordType::A => "A",
        RecordType::Aaaa => "AAAA",
        RecordType::Cname => "CNAME",
        RecordType::Ns => "NS",
        RecordType::Mx => "MX",
        RecordType::Txt => "TXT",
        RecordType::Soa => "SOA",
        RecordType::Ptr => "PTR",
        RecordType::Srv => "SRV",
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut query_type: Option<RecordType> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "-t" {
            match iter.next().and_then(|v| parse_type(v)) {
                Some(parsed) => query_type = Some(parsed),
                None => {
                    eprintln!("host: -t needs a type (A, AAAA, CNAME, NS, MX, TXT, SOA, PTR, SRV)");
                    eprint!("{USAGE}");
                    return 2;
                }
            }
        } else if let Some(value) = arg.strip_prefix("-t") {
            match parse_type(value) {
                Some(parsed) => query_type = Some(parsed),
                None => {
                    eprintln!("host: unknown query type '{value}'");
                    eprint!("{USAGE}");
                    return 2;
                }
            }
        } else if arg == "-h" || arg == "--help" {
            print!("{USAGE}");
            return 0;
        } else if arg == "-a" || arg == "-v" {
            eprintln!(
                "host: {arg} (verbose, dig-style output) is not supported; use nslookup -type=TYPE name"
            );
            return 2;
        } else if arg.starts_with('-') {
            eprintln!("host: unrecognized option '{arg}'");
            eprint!("{USAGE}");
            return 2;
        } else {
            positional.push(arg.as_str());
        }
    }
    if positional.is_empty() || positional.len() > 2 {
        eprint!("{USAGE}");
        return 2;
    }
    let name = positional[0];

    let conf = load_resolv_conf();
    let server = if positional.len() == 2 {
        match parse_server(positional[1]) {
            Some(server) => server,
            None => {
                eprintln!(
                    "host: server '{}' is not an IP literal (optionally ip#port)",
                    positional[1]
                );
                return 2;
            }
        }
    } else if let Some(first) = conf.nameservers.first() {
        SocketAddr::new(*first, 53)
    } else {
        eprintln!("Host {name} not found: no DNS servers configured in /etc/resolv.conf");
        return 1;
    };

    let (query_name, types): (String, Vec<RecordType>) = match (query_type, name.parse::<IpAddr>())
    {
        (None, Ok(ip)) => (reverse_name(ip), vec![RecordType::Ptr]),
        (Some(RecordType::Ptr), Ok(ip)) => (reverse_name(ip), vec![RecordType::Ptr]),
        (Some(single), _) => (name.to_string(), vec![single]),
        (None, Err(_)) => (
            name.to_string(),
            vec![RecordType::A, RecordType::Aaaa, RecordType::Mx],
        ),
    };

    let mut resolver = Resolver::with_socket_addrs(vec![server], entropy())
        .with_search_domains(conf.search_domains);
    let mut answered = false;
    let mut nxdomain = false;
    let mut last_error = String::new();
    for record_type in &types {
        match resolver.resolve(&query_name, *record_type) {
            Ok(records) => {
                for record in &records {
                    println!("{}", render(name, record));
                    answered = true;
                }
            }
            Err(error) => {
                if error.starts_with("NXDOMAIN") {
                    nxdomain = true;
                }
                last_error = error;
            }
        }
    }
    if answered {
        0
    } else if nxdomain {
        println!("Host {name} not found: 3(NXDOMAIN)");
        1
    } else if query_type.is_some() || types.len() == 1 {
        println!("Host {name} not found: {last_error}");
        1
    } else {
        println!("Host {name} has no A, AAAA or MX records");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(record_type: RecordType, data: RData) -> Record {
        Record {
            name: "example.com".to_string(),
            record_type,
            ttl: 300,
            data,
        }
    }

    #[test]
    fn renders_bind_shapes() {
        assert_eq!(
            render(
                "example.com",
                &record(RecordType::A, RData::A("192.0.2.1".parse().unwrap()))
            ),
            "example.com has address 192.0.2.1"
        );
        assert_eq!(
            render(
                "example.com",
                &record(
                    RecordType::Mx,
                    RData::Mx {
                        preference: 10,
                        exchange: "mail.example.com".to_string()
                    }
                )
            ),
            "example.com mail is handled by 10 mail.example.com."
        );
        assert_eq!(
            render(
                "192.0.2.1",
                &record(RecordType::Ptr, RData::Name("host.example.com".to_string()))
            ),
            "1.2.0.192.in-addr.arpa domain name pointer host.example.com."
        );
    }

    #[test]
    fn type_parsing() {
        assert_eq!(parse_type("mx"), Some(RecordType::Mx));
        assert_eq!(parse_type("bogus"), None);
    }
}
