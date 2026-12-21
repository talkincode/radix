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

#[test]
fn native_provisioning_and_expired_recovery_cli_contract() {
    use std::io::Write;
    use std::process::Stdio;

    let root = std::env::temp_dir().join(format!("radix-cli-lifecycle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    let db_path = root.join("radix.db");
    drop(radix_store::Store::open(&db_path).unwrap());

    let run = |args: &[&str], stdin_data: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_radix-server"));
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(input) = stdin_data {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    };

    let db = db_path.to_str().unwrap();
    // Bootstrap first local admin; second bootstrap must fail.
    let boot = run(
        &[
            "local-operator-bootstrap",
            "--database",
            db,
            "--id",
            "host-admin",
        ],
        None,
    );
    assert!(
        boot.status.success(),
        "{:?}",
        String::from_utf8_lossy(&boot.stderr)
    );
    let admin_token = String::from_utf8(boot.stdout).unwrap();
    assert_eq!(admin_token.trim().len(), 64);

    let dup_boot = run(
        &[
            "local-operator-bootstrap",
            "--database",
            db,
            "--id",
            "other-admin",
        ],
        None,
    );
    assert_eq!(dup_boot.status.code(), Some(1));

    // Create a viewer, refuse browser/ prefix and viewer escalation, rotate and disable.
    let viewer = run(
        &[
            "local-operator-create",
            "--database",
            db,
            "--id",
            "lab-viewer",
            "--role",
            "viewer",
        ],
        Some(&admin_token),
    );
    assert!(viewer.status.success());
    let viewer_token = String::from_utf8(viewer.stdout).unwrap();
    assert_eq!(viewer_token.trim().len(), 64);

    let bad_ns = run(
        &[
            "local-operator-create",
            "--database",
            db,
            "--id",
            "browser/bad",
            "--role",
            "viewer",
        ],
        Some(&admin_token),
    );
    assert_eq!(bad_ns.status.code(), Some(1));

    let denied_create = run(
        &[
            "local-operator-create",
            "--database",
            db,
            "--id",
            "escalated",
            "--role",
            "admin",
        ],
        Some(&viewer_token),
    );
    assert_eq!(denied_create.status.code(), Some(1));

    let rotated = run(
        &[
            "local-operator-rotate",
            "--database",
            db,
            "--id",
            "lab-viewer",
        ],
        Some(&admin_token),
    );
    assert!(rotated.status.success());
    let rotated_token = String::from_utf8(rotated.stdout).unwrap();
    assert_ne!(rotated_token, viewer_token);

    let old_audit = run(
        &[
            "audit-search",
            "--database",
            db,
            "--address",
            "192.0.2.1",
            "--limit",
            "10",
        ],
        Some(&viewer_token),
    );
    assert_eq!(old_audit.status.code(), Some(1));

    let new_audit = run(
        &[
            "audit-search",
            "--database",
            db,
            "--address",
            "192.0.2.1",
            "--limit",
            "10",
        ],
        Some(&rotated_token),
    );
    assert!(new_audit.status.success());

    // Refuse disabling the last enabled local admin; allow disabling the viewer.
    let disable_last = run(
        &[
            "local-operator-status",
            "--database",
            db,
            "--id",
            "host-admin",
            "--status",
            "disabled",
        ],
        Some(&admin_token),
    );
    assert_eq!(disable_last.status.code(), Some(1));

    let disable_viewer = run(
        &[
            "local-operator-status",
            "--database",
            db,
            "--id",
            "lab-viewer",
            "--status",
            "disabled",
        ],
        Some(&admin_token),
    );
    assert!(disable_viewer.status.success());

    let disabled_audit = run(
        &[
            "audit-search",
            "--database",
            db,
            "--address",
            "192.0.2.1",
            "--limit",
            "10",
        ],
        Some(&rotated_token),
    );
    assert_eq!(disabled_audit.status.code(), Some(1));

    // Provision owner and device as admin; reject viewer and disabled owner.
    let viewer_user = run(
        &[
            "provision-user",
            "--database",
            db,
            "--id",
            "alice",
            "--username",
            "Alice",
        ],
        Some(&rotated_token),
    );
    assert_eq!(viewer_user.status.code(), Some(1));

    let user = run(
        &[
            "provision-user",
            "--database",
            db,
            "--id",
            "alice",
            "--username",
            "Alice",
        ],
        Some(&admin_token),
    );
    assert!(user.status.success());

    let dev = run(
        &[
            "provision-device",
            "--database",
            db,
            "--id",
            "laptop-1",
            "--user",
            "alice",
            "--vlan",
            "10",
            "--name",
            "Alice laptop",
            "--type",
            "Laptop",
        ],
        Some(&admin_token),
    );
    assert!(dev.status.success());

    // Refuse --allow-expired before any certificate exists.
    let csr_hex = "ab".repeat(32);
    let no_cert_recovery = run(
        &[
            "invite-device",
            "--database",
            db,
            "--device",
            "laptop-1",
            "--csr-sha256",
            &csr_hex,
            "--ttl-secs",
            "60",
            "--allow-expired",
        ],
        Some(&admin_token),
    );
    assert_eq!(no_cert_recovery.status.code(), Some(1));

    // Disabling owner blocks creating another device until re-enabled.
    assert!(
        run(
            &[
                "user-status",
                "--database",
                db,
                "--id",
                "alice",
                "--status",
                "disabled",
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );
    assert_eq!(
        run(
            &[
                "provision-device",
                "--database",
                db,
                "--id",
                "laptop-2",
                "--user",
                "alice",
                "--vlan",
                "20",
            ],
            Some(&admin_token),
        )
        .status
        .code(),
        Some(1)
    );
    assert!(
        run(
            &[
                "user-status",
                "--database",
                db,
                "--id",
                "alice",
                "--status",
                "active",
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );
    assert!(
        run(
            &[
                "provision-device",
                "--database",
                db,
                "--id",
                "laptop-2",
                "--user",
                "alice",
                "--vlan",
                "20",
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );

    std::fs::remove_dir_all(root).unwrap();
}
