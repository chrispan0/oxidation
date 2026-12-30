//! `nslookup`: query DNS directly, BIND-compatible surface for
//! the non-interactive form. Resolution reuses the in-tree stub
//! resolver (`oxidation_net::dns`) — the same code DHCP lease
//! handling uses — so answers, CNAME following, TCP fallback on
//! truncation and search domains behave identically to the rest
//! of the guest. `/etc/hosts` is never consulted, as with BIND.
//!
//! Divergences from BIND, stated: no interactive mode (bare
//! `nslookup` prints usage), the server argument must be an IP
//! literal (optionally `ip#port`), and failures exit 1 where
//! BIND often exits 0 — scripts should see a failed lookup.

use std::net::{IpAddr, SocketAddr};

use oxidation_net::dns::{RData, Record, RecordType, Resolver};

use crate::resolv::{entropy, load_resolv_conf};

const USAGE: &str = "Usage: nslookup [-type=TYPE] name [server]\n\nQuery DNS for name (default: A and AAAA; an IP literal queries PTR).\nTYPE is one of A, AAAA, CNAME, NS, MX, TXT, SOA, PTR, SRV.\nserver is an IP literal, optionally ip#port; default is the first\nnameserver in /etc/resolv.conf. Interactive mode is not supported.\n";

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

fn type_name(record_type: RecordType) -> &'static str {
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

/// Reverse-lookup query name for an IP literal.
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

fn print_record(record: &Record) {
    match &record.data {
        RData::A(ip) => println!("Name:\t{}\nAddress: {}", record.name, ip),
        RData::Aaaa(ip) => println!("Name:\t{}\nAddress: {}", record.name, ip),
        RData::Name(target) => {
            println!(
                "{}\t{} = {}",
                record.name,
                type_name(record.record_type).to_lowercase(),
                target
            );
        }
        RData::Mx {
            preference,
            exchange,
        } => println!(
            "{}\tmail exchanger = {} {}",
            record.name, preference, exchange
        ),
        RData::Txt(strings) => {
            for text in strings {
                println!("{}\ttext = \"{}\"", record.name, text);
            }
        }
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => println!(
            "{}\tservice = {} {} {} {}",
            record.name, priority, weight, port, target
        ),
        RData::Soa { minimum_ttl } => {
            println!("{}\tsoa minimum ttl = {}", record.name, minimum_ttl);
        }
        RData::Unknown(_) => {
            println!(
                "{}\t{} record (undecoded)",
                record.name,
                type_name(record.record_type)
            );
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut query_type: Option<RecordType> = None;
    let mut positional: Vec<&str> = Vec::new();
    for arg in args {
        if let Some(value) = arg
            .strip_prefix("-type=")
            .or_else(|| arg.strip_prefix("-querytype="))
            .or_else(|| arg.strip_prefix("-q="))
            .or_else(|| arg.strip_prefix("type="))
        {
            match parse_type(value) {
                Some(parsed) => query_type = Some(parsed),
                None => {
                    eprintln!("nslookup: unknown query type '{value}'");
                    eprint!("{USAGE}");
                    return 2;
                }
            }
        } else if arg == "-h" || arg == "--help" {
            print!("{USAGE}");
            return 0;
        } else if arg.starts_with('-') {
            eprintln!("nslookup: unrecognized option '{arg}'");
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
                    "nslookup: server '{}' is not an IP literal (optionally ip#port)",
                    positional[1]
                );
                return 2;
            }
        }
    } else if let Some(first) = conf.nameservers.first() {
        SocketAddr::new(*first, 53)
    } else {
        eprintln!("** server can't find {name}: no DNS servers configured in /etc/resolv.conf");
        return 1;
    };

    // An IP literal with no explicit type is a reverse lookup.
    let (query_name, types): (String, Vec<RecordType>) = match (query_type, name.parse::<IpAddr>())
    {
        (None, Ok(ip)) => (reverse_name(ip), vec![RecordType::Ptr]),
        (Some(RecordType::Ptr), Ok(ip)) => (reverse_name(ip), vec![RecordType::Ptr]),
        (Some(single), _) => (name.to_string(), vec![single]),
        (None, Err(_)) => (name.to_string(), vec![RecordType::A, RecordType::Aaaa]),
    };

    println!("Server:\t\t{}", server.ip());
    println!("Address:\t{}#{}", server.ip(), server.port());
    println!();

    let mut resolver = Resolver::with_socket_addrs(vec![server], entropy())
        .with_search_domains(conf.search_domains);
    let mut answered = false;
    let mut last_error = String::new();
    for record_type in &types {
        match resolver.resolve(&query_name, *record_type) {
            Ok(records) => {
                if !answered {
                    println!("Non-authoritative answer:");
                    answered = true;
                }
                for record in &records {
                    print_record(record);
                }
            }
            Err(error) => last_error = error,
        }
    }
    if answered {
        0
    } else {
        eprintln!("** server can't find {name}: {last_error}");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name("192.168.1.5".parse().unwrap()),
            "5.1.168.192.in-addr.arpa"
        );
        assert_eq!(
            reverse_name("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn server_parsing() {
        assert_eq!(
            parse_server("1.1.1.1").map(|s| s.to_string()),
            Some("1.1.1.1:53".to_string())
        );
        assert_eq!(
            parse_server("127.0.0.1#5353").map(|s| s.to_string()),
            Some("127.0.0.1:5353".to_string())
        );
        assert_eq!(parse_server("dns.example"), None);
    }

    #[test]
    fn type_parsing_is_case_insensitive() {
        assert_eq!(parse_type("aaaa"), Some(RecordType::Aaaa));
        assert_eq!(parse_type("bogus"), None);
    }
}
