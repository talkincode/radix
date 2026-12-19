//! Exercise the authentication and accounting handlers without opening UDP sockets.
//! For synthetic loopback tests only. Each input line has a listener (4, 6, acct4 or acct6),
//! a space and one hex datagram. A single "-" indicates no response.

#[path = "../src/config.rs"]
mod config;
#[path = "../src/console/mod.rs"]
mod console;
#[allow(dead_code)] // This example does not expose operator dispatch.
#[path = "../src/disconnect.rs"]
mod disconnect;
#[path = "../src/eap.rs"]
mod eap;
#[path = "../src/fragments.rs"]
mod fragments;
#[path = "../src/https.rs"]
mod https;
#[path = "../src/issuer.rs"]
mod issuer;
#[path = "../src/management.rs"]
mod management;
#[path = "../src/radsec.rs"]
mod radsec;
#[allow(dead_code)] // This example does not start the production socket loop.
#[path = "../src/service.rs"]
mod service;
#[path = "../src/tls.rs"]
mod tls;

use radix_radius::Code;
use serde_json::json;
use std::{
    io::{self, BufRead, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    process::ExitCode,
};

fn request(line: &str, listeners: &[SocketAddr]) -> Option<(usize, SocketAddr, Vec<u8>)> {
    let (family, hex) = line.split_once(' ')?;
    let ip = match family {
        "4" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        "6" => IpAddr::V6(Ipv6Addr::LOCALHOST),
        _ => return None,
    };
    let listener = listeners
        .iter()
        .position(|addr| addr.is_ipv4() == ip.is_ipv4())?;
    if hex.len() > 2 * u16::MAX as usize
        || !hex.len().is_multiple_of(2)
        || !hex.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        return None;
    }
    let wire = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    Some((listener, SocketAddr::new(ip, 43000), wire))
}

fn exchange(
    handler: &mut service::Handler,
    auth: &[SocketAddr],
    acct: &[SocketAddr],
) -> io::Result<()> {
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (line, listeners, offset, code) = match line.strip_prefix("acct") {
            Some(rest) => (rest, acct, auth.len(), Code::AccountingRequest),
            None => (line.as_str(), auth, 0, Code::AccessRequest),
        };
        let reply = request(line, listeners).and_then(|(listener, peer, wire)| {
            handler.handle(offset + listener, code, peer, &wire)
        });
        if let Some((_, wire)) = reply {
            for byte in wire {
                write!(stdout, "{byte:02x}")?;
            }
        } else {
            write!(stdout, "-")?;
        }
        writeln!(stdout)?;
        stdout.flush()?;
    }
    Ok(())
}

fn run() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    let (Some(flag), Some(path), None) = (args.next(), args.next(), args.next()) else {
        return Err("expected --config PATH");
    };
    if flag != "--config" {
        return Err("expected --config PATH");
    }
    let config = config::Config::load(Path::new(&path))?;
    if config
        .auth_bind
        .iter()
        .chain(&config.acct_bind)
        .any(|addr| !addr.ip().is_loopback())
    {
        return Err("packet driver requires loopback listeners");
    }
    let listeners = config.auth_bind.clone();
    let acct = config.acct_bind.clone();
    let services = service::tls_policy::Services::load(&config)?;
    let mut handler = service::Handler::new(config, services)?;
    eprintln!("{}", json!({"event": "ready", "auth": listeners}));
    exchange(&mut handler, &listeners, &acct).map_err(|_| "packet driver I/O failure")?;
    eprintln!("{}", json!({"event": "stopped"}));
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{}", json!({"event": "error", "reason": reason}));
            ExitCode::FAILURE
        }
    }
}
