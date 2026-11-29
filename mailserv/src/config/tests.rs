use super::*;

#[test]
fn config_file_parses_and_precedence_holds() {
    use clap::Parser as _;

    // kebab-case keys, all optional.
    let file: FileConfig = toml::from_str(
        r#"
        host = "127.0.0.1"
        port = 2526
        domain = "file.example"
        max-data-bytes = 2048
        tls-cert = "cert.pem"
        "#,
    )
    .unwrap();

    // Defaults when neither CLI nor file provide a value.
    let resolved = resolve_config(Args::parse_from(["mailserv"]), file.clone()).unwrap();
    assert_eq!(resolved.host, "127.0.0.1");
    assert_eq!(resolved.port, 2526);
    assert_eq!(resolved.domain, "file.example");
    assert_eq!(resolved.max_data_bytes, 2048);
    assert_eq!(resolved.max_conn_duration_ms, DEFAULT_MAX_CONN_DURATION_MS);
    assert_eq!(resolved.tls_cert.as_deref(), Some("cert.pem"));
    // The resolver defaults to 1.1.1.1 when nothing is configured.
    assert_eq!(resolved.resolver, "1.1.1.1".parse::<Ipv4Addr>().unwrap());

    // CLI flags win over the file.
    let resolved = resolve_config(
        Args::parse_from([
            "mailserv",
            "--domain",
            "cli.example",
            "--port",
            "2527",
            "--max-data-bytes",
            "4096",
            "--resolver",
            "9.9.9.9",
        ]),
        file,
    )
    .unwrap();
    assert_eq!(resolved.domain, "cli.example");
    assert_eq!(resolved.port, 2527);
    assert_eq!(resolved.max_data_bytes, 4096);
    assert_eq!(resolved.resolver, "9.9.9.9".parse::<Ipv4Addr>().unwrap());
    // File value survives where the CLI is silent.
    assert_eq!(resolved.tls_cert.as_deref(), Some("cert.pem"));

    // No domain anywhere is a hard error.
    assert!(resolve_config(Args::parse_from(["mailserv"]), FileConfig::default()).is_err());
}

/// `max-dns-per-ip`: default, file, CLI precedence; 0 is an error.
#[test]
fn max_dns_per_ip_resolution() {
    use clap::Parser as _;
    let args = |extra: &[&str]| {
        let mut argv = vec!["mailserv", "--domain", "d.example", "--port", "2525"];
        argv.extend_from_slice(extra);
        Args::parse_from(argv)
    };
    let resolved = resolve_config(args(&[]), FileConfig::default()).unwrap();
    assert_eq!(resolved.max_dns_per_ip, limit::DEFAULT_DNS_PER_IP);
    let file: FileConfig = toml::from_str("max-dns-per-ip = 8").unwrap();
    assert_eq!(
        resolve_config(args(&[]), file.clone())
            .unwrap()
            .max_dns_per_ip,
        8
    );
    assert_eq!(
        resolve_config(args(&["--max-dns-per-ip", "2"]), file)
            .unwrap()
            .max_dns_per_ip,
        2
    );
    let err = resolve_config(args(&["--max-dns-per-ip", "0"]), FileConfig::default()).unwrap_err();
    assert!(err.to_string().contains("max-dns-per-ip"), "{err}");
}

/// `dns-connections`: defaults to the dns crate's default, the file
/// value applies, the CLI wins, and out-of-range values are a startup
/// error rather than being silently clamped.
#[test]
fn dns_connections_resolution() {
    use clap::Parser as _;
    let args = |extra: &[&str]| {
        let mut argv = vec!["mailserv", "--domain", "d.example", "--port", "2525"];
        argv.extend_from_slice(extra);
        Args::parse_from(argv)
    };

    let resolved = resolve_config(args(&[]), FileConfig::default()).unwrap();
    assert_eq!(resolved.dns_connections, dns::DEFAULT_CONNECTIONS);

    let file: FileConfig = toml::from_str("dns-connections = 4").unwrap();
    let resolved = resolve_config(args(&[]), file.clone()).unwrap();
    assert_eq!(resolved.dns_connections, 4);
    let resolved = resolve_config(args(&["--dns-connections", "3"]), file).unwrap();
    assert_eq!(resolved.dns_connections, 3);

    for bad in ["0", "17"] {
        let err =
            resolve_config(args(&["--dns-connections", bad]), FileConfig::default()).unwrap_err();
        assert!(err.to_string().contains("dns-connections"), "{err}");
    }
}

#[test]
fn resolver_from_config_file_wins_over_default() {
    use clap::Parser as _;

    let file: FileConfig = toml::from_str(
        r#"
        domain = "file.example"
        port = 2525
        resolver = "8.8.8.8"
        "#,
    )
    .unwrap();
    let resolved = resolve_config(Args::parse_from(["mailserv"]), file).unwrap();
    assert_eq!(resolved.resolver, "8.8.8.8".parse::<Ipv4Addr>().unwrap());
}

/// `resolver-ca` resolves CLI > file > none; unset means public roots
/// only.
#[test]
fn resolver_ca_resolution() {
    use clap::Parser as _;
    let args = |extra: &[&str]| {
        let mut argv = vec!["mailserv", "--domain", "d.example", "--port", "2525"];
        argv.extend_from_slice(extra);
        Args::parse_from(argv)
    };

    let resolved = resolve_config(args(&[]), FileConfig::default()).unwrap();
    assert_eq!(resolved.resolver_ca, None);

    let file: FileConfig = toml::from_str(r#"resolver-ca = "/etc/ca/file.pem""#).unwrap();
    let resolved = resolve_config(args(&[]), file.clone()).unwrap();
    assert_eq!(resolved.resolver_ca.as_deref(), Some("/etc/ca/file.pem"));

    let resolved = resolve_config(args(&["--resolver-ca", "/etc/ca/cli.pem"]), file).unwrap();
    assert_eq!(resolved.resolver_ca.as_deref(), Some("/etc/ca/cli.pem"));
}

/// Production-safe defaults. Port 25 (2525 is
/// for unprivileged testing), absolute storage paths, a 10 MiB message
/// limit, a 5-minute connection cap, 100 connections, 60 s shutdown
/// grace, and no user switch unless configured.
#[test]
fn production_defaults() {
    use clap::Parser as _;
    // An authority is set because the default port 25 refuses the
    // static fallback (AUDIT W1/P4); the defaults themselves are
    // unchanged.
    let resolved = resolve_config(
        Args::parse_from([
            "mailserv",
            "--domain",
            "d.example",
            "--authority",
            "/etc/mailserv/authority.json",
        ]),
        FileConfig::default(),
    )
    .unwrap();
    assert_eq!(resolved.port, 25);
    assert_eq!(resolved.spool_dir, "/var/lib/mailserv/spool");
    assert_eq!(resolved.maildir_dir, "/var/lib/mailserv/maildir");
    assert!(std::path::Path::new(&resolved.spool_dir).is_absolute());
    assert!(std::path::Path::new(&resolved.maildir_dir).is_absolute());
    assert_eq!(resolved.max_data_bytes, 10 * 1024 * 1024);
    assert_eq!(resolved.mailbox_quota_bytes, Some(10 * 1024 * 1024));
    assert_eq!(resolved.min_free_disk_bytes, Some(1024 * 1024 * 1024));
    assert_eq!(resolved.max_refused_rcpt_per_session, 20);
    assert_eq!(resolved.max_refused_rcpt_per_ip, 100);
    assert_eq!(resolved.max_conn_duration_ms, 300_000);
    assert_eq!(resolved.max_connections, 100);
    assert_eq!(resolved.shutdown_grace_ms, 60_000);
    assert_eq!(resolved.user, None);
    assert_eq!(resolved.group, None);
    assert_eq!(resolved.submission_port, None);
    assert_eq!(resolved.submissions_port, None);
}

/// The storage limits resolve CLI > file > default, and 0 disables
/// each.
#[test]
fn storage_limit_resolution() {
    use clap::Parser as _;
    let file = FileConfig {
        mailbox_quota_bytes: Some(5000),
        min_free_disk_bytes: Some(0),
        ..FileConfig::default()
    };
    let resolved = resolve_config(
        Args::parse_from(["mailserv", "--domain", "d.example", "--port", "2525"]),
        file.clone(),
    )
    .unwrap();
    assert_eq!(resolved.mailbox_quota_bytes, Some(5000));
    assert_eq!(resolved.min_free_disk_bytes, None, "0 disables the check");

    let resolved = resolve_config(
        Args::parse_from([
            "mailserv",
            "--domain",
            "d.example",
            "--port",
            "2525",
            "--mailbox-quota-bytes",
            "0",
            "--min-free-disk-bytes",
            "77",
        ]),
        file,
    )
    .unwrap();
    assert_eq!(resolved.mailbox_quota_bytes, None);
    assert_eq!(resolved.min_free_disk_bytes, Some(77));
}

/// Submission ports resolve CLI > file, and each needs TLS and a
/// credentials file; no two listeners may share a port.
#[test]
fn submission_listener_requirements() {
    use clap::Parser as _;
    let resolve = |argv: &[&str], file: FileConfig| {
        let mut full = vec!["mailserv", "--domain", "d.example", "--port", "2525"];
        full.extend_from_slice(argv);
        resolve_config(Args::parse_from(full), file)
    };
    let tls = ["--tls-cert", "c.pem", "--tls-key", "k.pem"];
    let file = FileConfig {
        auth_users_file: Some("/etc/mailserv/users".into()),
        submissions_port: Some(465),
        ..FileConfig::default()
    };

    let ok = resolve(
        &[&tls[..], &["--submission-port", "587"]].concat(),
        file.clone(),
    )
    .unwrap();
    assert_eq!(ok.submission_port, Some(587));
    assert_eq!(ok.submissions_port, Some(465));

    let err = resolve(&["--submission-port", "587"], file.clone()).unwrap_err();
    assert!(
        err.to_string().contains("needs tls-cert and tls-key"),
        "{err}"
    );

    let no_auth = FileConfig {
        auth_users_file: None,
        ..file.clone()
    };
    let err = resolve(&tls, no_auth).unwrap_err();
    assert!(err.to_string().contains("needs auth-users-file"), "{err}");

    let err = resolve(&[&tls[..], &["--submission-port", "465"]].concat(), file).unwrap_err();
    assert!(err.to_string().contains("are both 465"), "{err}");
}

/// `auth-users-file` resolves CLI > file, and a config file that still
/// uses the removed inline `auth-users` key is a startup error rather
/// than AUTH silently turning off. The CLI flag no longer exists.
#[test]
fn auth_users_file_resolution() {
    use clap::Parser as _;
    let args = |extra: &[&str]| {
        let mut argv = vec!["mailserv", "--domain", "d.example", "--port", "2525"];
        argv.extend_from_slice(extra);
        Args::parse_from(argv)
    };
    let file: FileConfig = toml::from_str(r#"auth-users-file = "/etc/a""#).unwrap();
    let resolved = resolve_config(args(&[]), file.clone()).unwrap();
    assert_eq!(resolved.auth_users_file.as_deref(), Some("/etc/a"));
    let resolved = resolve_config(args(&["--auth-users-file", "/etc/b"]), file).unwrap();
    assert_eq!(resolved.auth_users_file.as_deref(), Some("/etc/b"));

    let old: FileConfig = toml::from_str(r#"auth-users = "alice:secret""#).unwrap();
    let err = resolve_config(args(&[]), old).unwrap_err().to_string();
    assert!(err.contains("auth-users-file"), "{err}");
    assert!(!err.contains("secret"), "never echoes the old value: {err}");

    assert!(Args::try_parse_from(["mailserv", "--auth-users", "a:b"]).is_err());
}

/// `user`, `group` and `shutdown-grace-ms` resolve CLI > file;
/// `user`, `group` and `shutdown-grace-ms` resolve CLI > file; `group`
/// without `user` is a configuration error.
#[test]
fn user_group_and_grace_resolution() {
    use clap::Parser as _;
    let args = |extra: &[&str]| {
        let mut argv = vec!["mailserv", "--domain", "d.example", "--port", "2525"];
        argv.extend_from_slice(extra);
        Args::parse_from(argv)
    };
    let file: FileConfig =
        toml::from_str("user = \"mailserv\"\ngroup = \"mail\"\nshutdown-grace-ms = 5000").unwrap();
    let resolved = resolve_config(args(&[]), file.clone()).unwrap();
    assert_eq!(resolved.user.as_deref(), Some("mailserv"));
    assert_eq!(resolved.group.as_deref(), Some("mail"));
    assert_eq!(resolved.shutdown_grace_ms, 5000);

    let resolved = resolve_config(
        args(&["--user", "other", "--shutdown-grace-ms", "100"]),
        file,
    )
    .unwrap();
    assert_eq!(resolved.user.as_deref(), Some("other"));
    assert_eq!(resolved.shutdown_grace_ms, 100);

    let err = resolve_config(args(&["--group", "mail"]), FileConfig::default()).unwrap_err();
    assert!(err.to_string().contains("--group requires --user"), "{err}");
}

/// AUDIT_20261126B F3 (Medium). `FileConfig` ignores unknown keys, so
/// a typo in the TOML file silently removes a security control. The
/// worst case is `authority`: a misspelled key parses "successfully",
/// the authority path stays unset, and the server comes up on the
/// **static fallback that accepts every local-part at every hosted
/// domain** (README: "never run an internet-facing server without
/// --authority"), on the real MX port, with only an INFO line
/// distinguishing it in the startup log. The same applies to
/// `min-free-disk-bytes`, `mailbox-quota-bytes`, the listener gates
/// (`submission-port`), and everything else: the operator believes a
/// control is in force while the default silently applies. The
/// config file is a security-relevant input (the authority file's own
/// schema is strict for exactly this reason: unknown fields there are
/// rejected); unknown keys here must be a startup error too.
#[test]
fn unknown_config_keys_are_a_startup_error() {
    for bad in [
        // a typo'd authority key must not silently fall back to the
        // static accept-everything authority
        "domain = \"d.example\"\nauthorith = \"/etc/mailserv/authority.json\"\n",
        // a typo'd quota key must not silently remove the quota
        "domain = \"d.example\"\nmailbox-quota-bytez = 10485760\n",
        // a misspelled limit key must not silently keep the default
        "domain = \"d.example\"\nmaxconnection = 40\n",
    ] {
        assert!(
            toml::from_str::<FileConfig>(bad).is_err(),
            "unknown key silently ignored: {bad:?}"
        );
    }
}

/// AUDIT_20261126B F5 (Low). `domain` — the only required setting —
/// is used unvalidated as the `220` banner, the EHLO reply, the
/// `Received: by`, and the `Authentication-Results:` authserv-id.
/// An empty/whitespace value silently breaks forged-verdict
/// stripping (a sender-chosen authserv-id can never equal the
/// server's empty one), and a value containing CR/LF injects header
/// lines into the banner and into every delivered message. Every
/// other startup input is validated; `--domain` must be non-empty,
/// free of whitespace and control characters (a syntactic domain or
/// nothing), or startup must fail.
#[test]
fn domain_is_validated_at_startup() {
    use clap::Parser as _;
    for bad in ["", "   ", "a b", "mx1.example.org\rX-Injected: 1"] {
        let err = resolve_config(
            Args::parse_from(["mailserv", "--domain", bad]),
            FileConfig::default(),
        );
        assert!(err.is_err(), "--domain {bad:?} must be a startup error");
    }
}

/// AUDIT W1/P4: without an authority file the static fallback accepts
/// every local-part, so a privileged SMTP port (the production MX)
/// refuses to start without one. Unprivileged ports keep the
/// documented testing fallback; an authority satisfies any port.
#[test]
fn static_fallback_is_refused_on_privileged_smtp_ports() {
    use clap::Parser as _;
    let resolve = |extra: &[&str]| {
        let mut argv = vec!["mailserv", "--domain", "d.example"];
        argv.extend_from_slice(extra);
        resolve_config(Args::parse_from(argv), FileConfig::default())
    };

    // The default port 25, and every privileged port, need an authority.
    for port in ["25", "1", "587", "1023"] {
        let err = resolve(&["--port", port]).unwrap_err();
        assert!(
            err.to_string().contains("--authority"),
            "port {port}: {err}"
        );
    }
    // An authority (CLI or file) satisfies the check.
    assert!(resolve(&["--authority", "/etc/mailserv/authority.json"]).is_ok());
    let file: FileConfig = toml::from_str("authority = \"/etc/mailserv/authority.json\"").unwrap();
    assert!(
        resolve_config(
            Args::parse_from(["mailserv", "--domain", "d.example"]),
            file
        )
        .is_ok()
    );
    // Unprivileged ports keep the testing fallback.
    for port in ["1024", "2525", "65535"] {
        assert!(resolve(&["--port", port]).is_ok(), "port {port}");
    }
}
