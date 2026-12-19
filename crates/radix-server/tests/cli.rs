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

#[test]
fn invalid_startup_fails_before_io_and_redacts_inputs() {
    let root = std::env::temp_dir().join(format!("radix-cli-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("radix.toml");
    let example = include_str!("../../../radix.example.toml");
    for (input, reason) in [
        (example.to_owned(), "missing NAS secret"),
        (
            example.replace("::1\"]", "::1\", \"0:0:0:0:0:0:0:1\"]"),
            "ambiguous NAS endpoint",
        ),
        (
            format!("{example}\nsecret = 'sensitive-value'"),
            "invalid TOML",
        ),
        (example.replace(":1813", ":1812"), "duplicate listener"),
    ] {
        std::fs::write(&path, input).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_radix-server"))
            .arg("--config")
            .arg(&path)
            .env_remove("RADIX_LAB_SECRET")
            .output()
            .unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(err.contains(reason), "{err}");
        assert!(!err.contains("sensitive-value"));
        assert!(!root.join("radix.db").exists());
    }
    std::fs::remove_dir_all(root).unwrap();
}
