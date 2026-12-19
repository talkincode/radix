//! Serve one synthetic loopback RadSec connection over stdin/stdout.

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

use serde_json::json;
use std::{net::SocketAddr, path::Path};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 5 || args[1] != "--config" || args[3] != "--family" {
        return Err("expected --config PATH --family 4|6");
    }
    let peer: SocketAddr = match args[4].as_str() {
        "4" => "127.0.0.1:50500",
        "6" => "[::1]:50500",
        _ => return Err("invalid family"),
    }
    .parse()
    .unwrap();
    let config = config::Config::load(Path::new(&args[2]))?;
    let services = service::tls_policy::Services::load(&config)?;
    let transport = services
        .radsec
        .clone()
        .ok_or("missing RadSec configuration")?;
    let mut handler = service::Handler::new(config, services)?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let stream = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    let connection = transport.serve(stream, peer, tx, false);
    tokio::pin!(connection);
    eprintln!("{}", json!({"event":"ready"}));
    let result = loop {
        tokio::select! {
            result=&mut connection=>break result,
            Some(frame)=rx.recv()=>handler.frame(frame),
        }
    };
    eprintln!("{}", json!({"event":"stopped","reason":result.err()}));
    result
}
