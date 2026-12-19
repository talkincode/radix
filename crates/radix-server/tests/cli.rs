use std::process::Command;

#[test]
fn offline_cli_contract() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_radix-server"))
            .args(args)
            .output()
            .unwrap()
    };
    let version = run(&["--version"]);
    assert!(version.status.success());
    let v = env!("CARGO_PKG_VERSION");
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        format!("radix-server {v} (core {v})")
    );
    let check = run(&["--self-check"]);
    assert!(check.status.success());
    assert!(check.stdout.starts_with(b"offline self-check passed"));
    for args in [&[][..], &["--serve"], &["--version", "extra"]] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}
