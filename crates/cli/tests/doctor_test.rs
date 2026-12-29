use std::fs;

fn test_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("scopegate-doctor-{}-{}", name, std::process::id()))
}

fn write_config(dir: &std::path::Path, contents: &str) -> std::path::PathBuf {
    let config = dir.join("scopegate.toml");
    fs::write(&config, contents).unwrap();
    config
}

fn cleanup(dir: &std::path::Path) {
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn doctor_safe_config_passes() {
    let dir = test_dir("safe");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:8081"
admin_token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
biscuit_root_public_key = "abc"
store_backend = "sqlite_wal"
database_url = "sqlite://./.scopegate/scopegate.db"
fail_closed = true
require_token_scope_for_action = true
audit_algorithm = "sha256"
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_ok(), "safe config should pass doctor: {result:?}");

    cleanup(&dir);
}

#[test]
fn doctor_fail_closed_false_fails() {
    let dir = test_dir("fail_closed_false");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
fail_closed = false
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "fail_closed=false should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_no_admin_token_fails() {
    let dir = test_dir("no_admin_token");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
fail_closed = true
require_token_scope_for_action = true
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "missing admin token should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_non_loopback_fails() {
    let dir = test_dir("non_loopback");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "0.0.0.0:8080"
admin_token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
fail_closed = true
require_token_scope_for_action = true
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "non-loopback should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_dry_run_true_fails() {
    let dir = test_dir("dry_run_true");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
fail_closed = true
require_token_scope_for_action = true
dry_run = true
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "dry_run=true should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_gateway_validation_rules_table() {
    let valid_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let cases: &[(&str, &str, bool)] = &[
        (
            "fnv1a64_fails",
            r#"audit_algorithm = "fnv1a64""#,
            false,
        ),
        (
            "hmac_missing_key_fails",
            r#"audit_algorithm = "hmac-sha256""#,
            false,
        ),
        (
            "hmac_empty_key_fails",
            r#"audit_algorithm = "hmac-sha256"
audit_key = "   ""#,
            false,
        ),
        (
            "cedar_both_set_fails",
            r#"cedar_policy = "permit(principal, action, resource);"
cedar_policy_path = "./policy.cedar""#,
            false,
        ),
        ("zero_timeout_fails", "request_timeout_secs = 0", false),
        ("zero_body_fails", "max_body_bytes = 0", false),
        (
            "zero_concurrency_fails",
            "max_concurrent_requests = 0",
            false,
        ),
        (
            "valid_hmac_passes",
            r#"audit_algorithm = "hmac-sha256"
audit_key = "super-secret-key"
request_timeout_secs = 5
max_body_bytes = 65536
max_concurrent_requests = 64"#,
            true,
        ),
    ];

    for (name, extra, should_pass) in cases {
        let dir = test_dir(name);
        fs::create_dir_all(&dir).unwrap();
        let body = format!(
            "[gateway]\nlisten_addr = \"127.0.0.1:8080\"\nadmin_token_sha256 = \"{valid_hash}\"\nfail_closed = true\nrequire_token_scope_for_action = true\n{extra}\n"
        );
        let config = write_config(&dir, &body);
        let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
        assert_eq!(
            result.is_ok(),
            *should_pass,
            "case {name} expected ok={should_pass}, got {result:?}"
        );
        cleanup(&dir);
    }
}

#[test]
fn doctor_malformed_admin_token_hashes_fail() {
    let cases: &[(&str, &str)] = &[
        (
            "malformed_legacy_hash",
            r#"admin_token_sha256 = "deadbeef""#,
        ),
        (
            "malformed_labeled_hash",
            r#"[[gateway.admin_credentials]]
label = "ops"
token_sha256 = "not-64-hex""#,
        ),
    ];

    for (name, token_cfg) in cases {
        let dir = test_dir(name);
        fs::create_dir_all(&dir).unwrap();
        let body = format!(
            "[gateway]\nlisten_addr = \"127.0.0.1:8080\"\nfail_closed = true\nrequire_token_scope_for_action = true\n{token_cfg}\n"
        );
        let config = write_config(&dir, &body);
        let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
        assert!(result.is_err(), "case {name} should fail doctor");
        cleanup(&dir);
    }
}
