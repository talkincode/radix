//! Initial browser operator and recovery through trusted local host access.
use crate::console::passwords::{hash_password, valid_password};
use radix_store::{ConsoleError, Store, normalize_operator_username};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read},
    path::Path,
    process::ExitCode,
};
use zeroize::Zeroizing;

pub(crate) const BOOTSTRAP: &str = "operator-bootstrap --database PATH --username NAME";
pub(crate) const RECOVER: &str = "operator-recover --database PATH --username NAME";

pub(crate) fn run(recover: bool, args: &[OsString]) -> ExitCode {
    match execute(recover, args) {
        Ok(()) => {
            println!("Browser administrator ready.");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}

fn execute(recover: bool, args: &[OsString]) -> Result<(), &'static str> {
    let mut database = None;
    let mut username = None;
    let (pairs, trailing) = args.as_chunks::<2>();
    if !trailing.is_empty() {
        return Err("expected --database PATH --username NAME");
    }
    for [option, value] in pairs {
        match option.to_str() {
            Some("--database") if database.is_none() => database = Some(Path::new(value)),
            Some("--username") if username.is_none() => {
                username = value.to_str().and_then(normalize_operator_username)
            }
            _ => return Err("expected --database PATH --username NAME"),
        }
    }
    let database = database.ok_or("database path required")?;
    let username = username.ok_or("valid operator username required")?;
    let input = io::stdin();
    if input.is_terminal() {
        return Err("provide the password as one line on redirected stdin");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .lock()
        .take(515)
        .read_to_end(&mut bytes)
        .map_err(|_| "password input unavailable")?;
    if bytes.len() >= 515 {
        return Err("password exceeds the input limit");
    }
    let value = std::str::from_utf8(&bytes).map_err(|_| "password must be UTF-8")?;
    let password = value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value);
    if !valid_password(password, &username) {
        return Err("use a password with 15 to 128 characters, different from the username");
    }
    let hash = hash_password(password)?;
    let mut store = Store::open_existing(database).map_err(|_| "operator database unavailable")?;
    let outcome = if recover {
        store.recover_operator(&username, &hash)
    } else {
        let mut handle = [0; 16];
        getrandom::fill(&mut handle).map_err(|_| "operator entropy unavailable")?;
        store.bootstrap_operator(&username, &hash, handle)
    };
    outcome.map(|_| ()).map_err(|error| match error {
        ConsoleError::Conflict | ConsoleError::Forbidden => "operator bootstrap or recovery denied",
        ConsoleError::Invalid => "invalid operator identity or credential",
        ConsoleError::Storage => "cannot commit operator change",
    })
}
