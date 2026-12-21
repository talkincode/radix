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

#[test]
fn retention_backup_checkpoint_and_restore_check_cli_contract() {
    use std::io::Write;
    use std::process::Stdio;

    let root = std::env::temp_dir().join(format!("radix-cli-maint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();

    let db_path = root.join("live.db");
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
        if let Some(data) = stdin_data {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(data.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    };

    // Provision DB and verify --help lists new maintenance commands.
    let help = run(&["--help"], None);
    assert!(help.status.success());
    let help_text = String::from_utf8(help.stdout).unwrap();
    for cmd_name in ["prune-retention", "checkpoint", "backup", "restore-check"] {
        assert!(help_text.contains(cmd_name), "missing {cmd_name} in --help");
    }
    assert!(db_path.exists());

    let db = db_path.to_str().unwrap();
    let admin_out = run(
        &["local-operator-bootstrap", "--database", db, "--id", "adm"],
        None,
    );
    assert!(admin_out.status.success());
    let admin_token = String::from_utf8(admin_out.stdout).unwrap();

    let viewer_out = run(
        &[
            "local-operator-create",
            "--database",
            db,
            "--id",
            "vw",
            "--role",
            "viewer",
        ],
        Some(&admin_token),
    );
    assert!(viewer_out.status.success());
    let viewer_token = String::from_utf8(viewer_out.stdout).unwrap();

    // Role checks + invalid parameter checks.
    assert_eq!(
        run(
            &[
                "prune-retention",
                "--database",
                db,
                "--trace-max-age-secs",
                "60"
            ],
            Some(&viewer_token),
        )
        .status
        .code(),
        Some(1)
    );
    assert_eq!(
        run(
            &[
                "prune-retention",
                "--database",
                db,
                "--trace-max-age-secs",
                "0"
            ],
            Some(&admin_token),
        )
        .status
        .code(),
        Some(1)
    );

    let dry = run(
        &[
            "prune-retention",
            "--database",
            db,
            "--trace-max-age-secs",
            "60",
            "--address-max-age-secs",
            "60",
            "--invitation-max-age-secs",
            "60",
            "--dry-run",
        ],
        Some(&admin_token),
    );
    assert!(dry.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert!(dry_json["audit_id"].is_null());

    let pruned = run(
        &[
            "prune-retention",
            "--database",
            db,
            "--trace-max-age-secs",
            "60",
        ],
        Some(&admin_token),
    );
    assert!(pruned.status.success());
    let pruned_json: serde_json::Value = serde_json::from_slice(&pruned.stdout).unwrap();
    assert_eq!(pruned_json["dry_run"], false);
    assert!(pruned_json["audit_id"].as_i64().unwrap() > 0);

    // Backup + automatic checkpoint sidecar.
    let backup_before = root.join("before.db");
    let cp_before = root.join("before.db.checkpoint.json");
    assert_eq!(
        run(
            &[
                "backup",
                "--database",
                db,
                "--output",
                backup_before.to_str().unwrap(),
            ],
            Some(&viewer_token),
        )
        .status
        .code(),
        Some(1)
    );
    assert!(!backup_before.exists() && !cp_before.exists());

    assert!(
        run(
            &[
                "backup",
                "--database",
                db,
                "--output",
                backup_before.to_str().unwrap(),
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );
    assert!(backup_before.exists() && cp_before.exists());
    let cp_text = std::fs::read_to_string(&cp_before).unwrap();
    assert!(!cp_text.contains(admin_token.trim()));
    assert!(!cp_text.contains(viewer_token.trim()));

    // Refuses overwriting existing backup or checkpoint.
    assert!(
        !run(
            &[
                "backup",
                "--database",
                db,
                "--output",
                backup_before.to_str().unwrap(),
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );

    // Mutate DB state -> export post-mutation checkpoint -> stale backup rejected.
    assert!(
        run(
            &[
                "provision-user",
                "--database",
                db,
                "--id",
                "bob",
                "--username",
                "Bob",
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );

    let latest_cp = root.join("latest.checkpoint.json");
    assert!(
        run(
            &[
                "checkpoint",
                "--database",
                db,
                "--output",
                latest_cp.to_str().unwrap(),
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );
    assert_eq!(
        run(
            &[
                "restore-check",
                "--backup",
                backup_before.to_str().unwrap(),
                "--checkpoint",
                latest_cp.to_str().unwrap(),
            ],
            Some(&admin_token),
        )
        .status
        .code(),
        Some(1)
    );

    // Fresh backup matches latest_cp and restores atomically once.
    let backup_after = root.join("after.db");
    let cp_after = root.join("after.cp.json");
    assert!(
        run(
            &[
                "backup",
                "--database",
                db,
                "--output",
                backup_after.to_str().unwrap(),
                "--checkpoint",
                cp_after.to_str().unwrap(),
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );

    let restored = root.join("restored.db");
    // Viewer denied and destination not created.
    assert_eq!(
        run(
            &[
                "restore-check",
                "--backup",
                backup_after.to_str().unwrap(),
                "--checkpoint",
                cp_after.to_str().unwrap(),
                "--restore-to",
                restored.to_str().unwrap(),
            ],
            Some(&viewer_token),
        )
        .status
        .code(),
        Some(1)
    );
    assert!(!restored.exists());

    // Admin restores against both backup's digest checkpoint and standalone checkpoint.
    assert!(
        run(
            &[
                "restore-check",
                "--backup",
                backup_after.to_str().unwrap(),
                "--checkpoint",
                cp_after.to_str().unwrap(),
                "--restore-to",
                restored.to_str().unwrap(),
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );
    assert!(restored.exists());
    // Refuses overwriting existing restored target.
    assert!(
        !run(
            &[
                "restore-check",
                "--backup",
                backup_after.to_str().unwrap(),
                "--checkpoint",
                latest_cp.to_str().unwrap(),
                "--restore-to",
                restored.to_str().unwrap(),
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );

    // Tampering backup bytes fails digest verification.
    let corrupted = root.join("corrupted.db");
    std::fs::copy(&backup_after, &corrupted).unwrap();
    let mut bytes = std::fs::read(&corrupted).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&corrupted, bytes).unwrap();
    assert_eq!(
        run(
            &[
                "restore-check",
                "--backup",
                corrupted.to_str().unwrap(),
                "--checkpoint",
                cp_after.to_str().unwrap(),
            ],
            Some(&admin_token),
        )
        .status
        .code(),
        Some(1)
    );

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn record_observation_cli_contract() {
    use std::io::Write;
    use std::process::Stdio;

    let root = std::env::temp_dir().join(format!("radix-cli-obs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    let db_path = root.join("live.db");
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
        if let Some(data) = stdin_data {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(data.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    };

    let help = String::from_utf8(run(&["--help"], None).stdout).unwrap();
    assert!(help.contains("record-observation"));

    let db = db_path.to_str().unwrap();
    let admin_token = String::from_utf8(
        run(
            &["local-operator-bootstrap", "--database", db, "--id", "adm"],
            None,
        )
        .stdout,
    )
    .unwrap();
    let viewer_token = String::from_utf8(
        run(
            &[
                "local-operator-create",
                "--database",
                db,
                "--id",
                "vw",
                "--role",
                "viewer",
            ],
            Some(&admin_token),
        )
        .stdout,
    )
    .unwrap();
    assert!(
        run(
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
                "dev-a",
                "--user",
                "alice",
                "--vlan",
                "10",
            ],
            Some(&admin_token),
        )
        .status
        .success()
    );

    // Invalid kind/outcome rejected before touching DB.
    assert_eq!(
        run(
            &[
                "record-observation",
                "--database",
                db,
                "--device",
                "dev-a",
                "--cert",
                "missing",
                "--kind",
                "endpoint_ipv4_probe",
                "--outcome",
                "ack",
                "--source",
                "lab",
            ],
            Some(&admin_token),
        )
        .status
        .code(),
        Some(1)
    );
    // Viewer denied.
    assert_eq!(
        run(
            &[
                "record-observation",
                "--database",
                db,
                "--device",
                "dev-a",
                "--cert",
                "missing",
                "--kind",
                "disconnect_reply",
                "--outcome",
                "ack",
                "--transport",
                "udp",
                "--source",
                "lab",
            ],
            Some(&viewer_token),
        )
        .status
        .code(),
        Some(1)
    );
    // Unrevoked/missing certificate rejected with conflict.
    assert_eq!(
        run(
            &[
                "record-observation",
                "--database",
                db,
                "--device",
                "dev-a",
                "--cert",
                "missing",
                "--kind",
                "disconnect_reply",
                "--outcome",
                "ack",
                "--transport",
                "udp",
                "--source",
                "lab",
            ],
            Some(&admin_token),
        )
        .status
        .code(),
        Some(1)
    );

    let _ = std::fs::remove_dir_all(root);
}
