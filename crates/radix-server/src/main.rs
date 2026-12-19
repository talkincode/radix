fn main() -> std::process::ExitCode {
    radix_server::run_cli(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}
