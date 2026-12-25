use loader_api::{
    ClientRoute, EndpointConfig, device_fingerprint_fields, identifier, normalize_platform, obf,
    role, target, valid_blob_id, valid_rel_path, validate_unit,
};
use serde_json::json;

#[test]
fn obfuscation_zeroize_and_integrity_work() {
    let s = obf!("remember_login");
    assert_eq!(s, "remember_login");

    let guarded = loader_api::protection::obf_guard!("ephemeral-secret");
    assert_eq!(guarded.as_str(), "ephemeral-secret");
    drop(guarded);

    let mut secret = String::from("super-secret-token");
    obf::zeroize_string(&mut secret);
    assert!(secret.is_empty());

    // Known SHA-256 test vector for "abc"
    assert_eq!(
        loader_api::protection::sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let self_hash = loader_api::protection::self_exe_sha256().unwrap();
    assert_eq!(self_hash.len(), 64);
    assert!(loader_api::protection::verify_self_sha256(&self_hash));
    assert!(!loader_api::protection::verify_self_sha256(&"0".repeat(64)));
}

#[test]
fn validates_identifiers_paths_and_units() {
    assert!(identifier("abc-123_XYZ"));
    assert!(!identifier("ab"));
    assert!(!identifier("bad/name"));

    assert!(valid_rel_path("bin/injector.exe"));
    assert!(valid_rel_path("payload.dll"));
    assert!(!valid_rel_path("../escape.sh"));
    assert!(!valid_rel_path(".hidden"));

    assert_eq!(target("unit.windows.json"), Some("windows"));
    assert_eq!(target("sub/unit.linux.json"), Some("linux"));
    assert_eq!(target("unit.json"), Some("all"));
    assert_eq!(target("other.json"), None);

    assert!(role(&json!("cue")).is_ok());
    assert!(role(&json!("act")).is_ok());
    assert!(role(&json!("encore")).is_ok());
    assert!(role(&json!("curtain")).is_ok());
    assert!(role(&json!("admin")).is_err());

    assert!(valid_blob_id(&"a".repeat(32)));
    assert!(!valid_blob_id("short"));

    let u = validate_unit(r#"{"kind":"exec","entry":"lancet","args":["-p","Game.exe"]}"#).unwrap();
    assert_eq!(u.kind, "exec");
    assert_eq!(u.cleanup, "after_exit");
    assert!(u.memexec);
    let u = validate_unit(r#"{"kind":"exec","entry":"lancet","memexec":false}"#).unwrap();
    assert!(!u.memexec);
    assert!(validate_unit(r#"{"kind":"exec","entry":"lancet","command":"bad"}"#).is_err());
    assert!(validate_unit(r#"{"kind":"shell","entry":"run.sh","command":"sh run.sh"}"#).is_ok());
}

#[test]
fn routes_and_fingerprints_are_consistent() {
    assert_eq!(ClientRoute::Login.name(), "login");
    assert_eq!(ClientRoute::RememberLogin.name(), "remember_login");
    assert_eq!(ClientRoute::Run.name(), "run");
    assert_eq!(ClientRoute::Scripts.name(), "scripts");
    assert_eq!(normalize_platform(Some("Linux")), "linux");
    assert_eq!(normalize_platform(Some("WINDOWS")), "windows");
    assert_eq!(normalize_platform(None), "unknown");

    let fp = device_fingerprint_fields(&json!({
        "os": "Linux",
        "arch": "x86_64",
        "host": " Box ",
        "os_user": "Eva"
    }));
    assert_eq!(
        fp,
        ("linux".into(), "x86_64".into(), "box".into(), "eva".into())
    );

    let ep = EndpointConfig::from_origin("https://vps.example.com:9443/");
    assert_eq!(ep.port(), 9443);
    assert_eq!(
        ep.api_url("login"),
        "https://vps.example.com:9443/api/login"
    );
    assert!(ep.host_allowed("127.0.0.1:9443"));
    assert!(ep.host_allowed("localhost:9443"));
    assert!(!ep.host_allowed("evil.com:9443"));
}

#[test]
fn rejects_insecure_or_ambiguous_endpoints() {
    for origin in [
        "http://vps.example",
        "ftp://127.0.0.1",
        "https://user:pass@example.com",
        "https://example.com/api",
        "https://example.com?token=x",
        "https://example.com/#fragment",
    ] {
        assert!(
            EndpointConfig::from_origin(origin).validate().is_err(),
            "{origin}"
        );
    }
    for (origin, port) in [
        ("https://example.com", 443),
        ("http://127.0.0.1:8787", 8787),
        ("http://[::1]:8787", 8787),
    ] {
        let endpoint = EndpointConfig::from_origin(origin);
        assert!(endpoint.validate().is_ok());
        assert_eq!(endpoint.port(), port);
    }
}

#[test]
fn roles_are_closed_and_permissions_are_explicit() {
    use loader_api::Role;
    assert_eq!(
        Role::ALL,
        [Role::Cue, Role::Act, Role::Encore, Role::Curtain]
    );
    assert!(Role::Curtain.allows(Role::Curtain));
    assert!(Role::Curtain.allows(Role::Encore));
    assert!(Role::Curtain.allows(Role::Act));
    assert!(Role::Curtain.allows(Role::Cue));
    assert!(!Role::Encore.allows(Role::Curtain));
    assert!(Role::Encore.allows(Role::Encore));
    assert!(Role::Encore.allows(Role::Act));
    assert!(Role::Encore.allows(Role::Cue));
    assert!(!Role::Act.allows(Role::Encore));
    assert!(Role::Act.allows(Role::Act));
    assert!(Role::Act.allows(Role::Cue));
    assert!(Role::Cue.allows(Role::Cue));
    assert!(!Role::Cue.allows(Role::Act));
    for name in ["admin", "", "Act", "basic", "unknown"] {
        assert!(name.parse::<Role>().is_err());
    }
    for role in Role::ALL {
        assert_eq!(role.as_str().parse::<Role>(), Ok(role));
    }
}

#[test]
fn semver_validation_and_comparison() {
    use loader_api::{semver_gt, valid_semver};
    assert!(valid_semver("0.1.0"));
    assert!(valid_semver("1.12.3-beta.1"));
    assert!(!valid_semver("0.1"));
    assert!(!valid_semver("v1.0.0"));
    assert!(semver_gt("0.2.0", "0.1.9"));
    assert!(semver_gt("1.0.0", "0.99.99"));
    assert!(!semver_gt("0.1.0", "0.1.0"));
    assert!(!semver_gt("0.1.0", "0.2.0"));
}
