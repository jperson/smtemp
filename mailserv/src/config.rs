//! Settings: the command-line flags and the TOML config file (both from
//! one definition, [`Settings`]), their merge into [`Config`] (CLI over
//! file over built-in defaults), and the startup checks on the result.
//!
//! [`Config`] has two halves: [`ServerConfig`], what the server itself
//! uses (listeners, TLS, connection limits, the resolver, the service
//! user), and [`MxConfig`], what the stock policy uses (message and
//! storage limits, AUTH, the stores, the recipient authority).

use anyhow::Result;
use clap::Parser;
use serde::Deserialize;
use std::net::Ipv4Addr;

use mx::limit;

/// A small, secure SMTP server: accepts and verifies mail (SPF, DKIM,
/// DMARC); supports STARTTLS, AUTH, and a closed relay policy.
#[derive(Parser, Debug, Clone, Default)]
#[command(version, about, long_about = None)]
pub struct Args {
    /// A utility to run instead of the server.
    #[command(subcommand)]
    pub command: Option<Command>,

    /// The settings given as flags.
    #[command(flatten)]
    pub(crate) settings: Settings,

    /// TOML configuration file; CLI flags override file values. Its keys
    /// are the flags above without the leading `--` (`port = 2525`,
    /// `max-data-bytes = 1048576`); every key is optional, and an unknown
    /// key is an error.
    #[arg(long, value_name = "FILE")]
    pub(crate) config: Option<String>,
}

/// Utilities run instead of the server.
#[derive(clap::Subcommand, Debug, Clone)]
pub enum Command {
    /// Read a password from stdin (hidden when it's a terminal) and print
    /// its argon2id hash for a line `user:<hash>` in --auth-users-file.
    HashPassword,
}

/// Defines [`Settings`] from one list of fields: each is an optional
/// command-line flag (`--max-data-bytes`) and an optional key of the
/// config file (`max-data-bytes`), and `Settings::or` merges two sets
/// field by field. Adding a setting is adding it here, then resolving it
/// in [`resolve_config`].
macro_rules! settings {
    ($(#[$meta:meta])* pub struct Settings { $( $(#[$field_meta:meta])* $field:ident : $ty:ty, )* }) => {
        $(#[$meta])*
        #[derive(clap::Args, Deserialize, Debug, Clone, Default)]
        #[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
        pub struct Settings {
            $( $(#[$field_meta])* pub(crate) $field: Option<$ty>, )*
        }

        impl Settings {
            /// Each setting from `self`, or from `other` where `self` has
            /// none.
            fn or(self, other: Settings) -> Settings {
                Settings { $( $field: self.$field.or(other.$field), )* }
            }
        }
    };
}

settings! {
    /// Every setting, unresolved: the flags given, or the keys of the
    /// config file (kebab-case, every one optional). Unknown keys in the
    /// file are a parse error: a typo'd key (say `authorith`) must not
    /// silently leave a security control at its default (for `authority`,
    /// the accept-every-local-part fallback).
    pub struct Settings {
    /// Address to listen on (default 0.0.0.0).
    #[arg(long)]
    host: String,

    /// Port to listen on (default 25).
    #[arg(long)]
    port: u16,

    /// Also listen for message submission with STARTTLS on this port
    /// (normally 587). AUTH is offered only on submission ports, and is
    /// required there; needs --tls-cert/--tls-key and --auth-users-file.
    #[arg(long, value_name = "PORT")]
    submission_port: u16,

    /// Also listen for message submission over implicit TLS on this port
    /// (normally 465, RFC 8314); same requirements as --submission-port.
    #[arg(long, value_name = "PORT")]
    submissions_port: u16,

    /// This server's domain, used in the greeting and `Received:` headers
    /// (required, here or in the config file).
    #[arg(long)]
    domain: String,

    /// Message size limit in bytes.
    #[arg(long)]
    max_data_bytes: usize,

    /// Default storage quota for each mailbox, in bytes (default 10 MiB; 0
    /// for no default), used when the authority file sets no `quota-bytes`
    /// for the mailbox or its domain. A recipient whose mailbox holds its
    /// quota gets `452 4.2.2 Mailbox full` at RCPT, so the sender retries.
    #[arg(long, value_name = "BYTES")]
    mailbox_quota_bytes: u64,

    /// Free space the spool and maildir filesystems must keep, in bytes
    /// (default 1 GiB; 0 for no check). Below it, new mail gets
    /// `452 4.3.1 Insufficient system storage`.
    #[arg(long, value_name = "BYTES")]
    min_free_disk_bytes: u64,

    /// Refused recipients (unknown addresses, relay attempts) a connection
    /// may have before its next RCPT gets `421` and it is closed (default
    /// 20; 0 for no limit). RSET doesn't reset the count.
    #[arg(long, value_name = "N")]
    max_refused_rcpt_per_session: u32,

    /// Refused recipients per source IP per 15 minutes, across connections
    /// (default 100; 0 for no limit). Past it, every RCPT from that IP gets
    /// `421` (valid recipients too, so probing learns nothing) until the
    /// window ends.
    #[arg(long, value_name = "N")]
    max_refused_rcpt_per_ip: u32,

    /// Whole-connection time limit in milliseconds (default 300000).
    #[arg(long)]
    max_conn_duration_ms: u64,

    /// Per-read idle time limit in milliseconds (default 15000).
    #[arg(long)]
    max_read_duration_ms: u64,

    /// Maximum simultaneous connections, server-wide.
    #[arg(long, value_name = "N")]
    max_connections: u32,

    /// Maximum simultaneous connections from a single source IP.
    #[arg(long, value_name = "N")]
    max_conn_per_ip: u32,

    /// Maximum new connections per 60-second window from a single
    /// source IP (connection churn / flood budget).
    #[arg(long, value_name = "N")]
    max_conn_rate_per_ip: u32,

    /// Maximum concurrent DNS-backed checks (SPF, DKIM, DMARC) for one
    /// source IP. Further checks wait up to 10 s, then get a temporary
    /// failure (451).
    #[arg(long, value_name = "N")]
    max_dns_per_ip: usize,

    /// PEM certificate for STARTTLS (requires --tls-key).
    #[arg(long)]
    tls_cert: String,

    /// PEM private key for STARTTLS (requires --tls-cert).
    #[arg(long)]
    tls_key: String,

    /// File of SASL credentials for AUTH PLAIN/LOGIN: one user:hash per
    /// line, where hash is an argon2id string from `mailserv
    /// hash-password`; # comments allowed. Must not be accessible to other
    /// users (chmod 600 or 640). Read at startup, before privileges are
    /// dropped, and again on SIGHUP (as the service user: give it owner
    /// root, group the service group and mode 0640 for that). AUTH is
    /// only offered on the submission ports, over TLS.
    #[arg(long, value_name = "FILE")]
    auth_users_file: String,

    /// Sender grants file: what each AUTH login may send as (MAIL FROM
    /// and every From: author), one user=grant|grant line per login; a
    /// grant is an exact address or @domain. A login without a line can't
    /// send. Read with --auth-users-file: at startup, and again on SIGHUP.
    #[arg(long, value_name = "FILE")]
    auth_senders_file: String,

    /// DNS resolver address (DNS-over-TLS on port 853) used for SPF,
    /// DKIM key, and DMARC lookups.
    #[arg(long)]
    resolver: Ipv4Addr,

    /// PEM file of extra CA certificates to trust for the resolver's
    /// DNS-over-TLS certificate, so a local resolver with a private or
    /// self-signed certificate can be used. Added to the public roots, not
    /// substituted, so public resolvers keep working. The certificate must
    /// name the --resolver address as an IP subject alternative name.
    #[arg(long, value_name = "FILE")]
    resolver_ca: String,

    /// Pipelined DNS-over-TLS connections to the resolver (1-16, default
    /// 2). Each carries up to 64 queries in flight.
    #[arg(long, value_name = "N")]
    dns_connections: usize,

    /// Queue directory where accepted messages are spooled before
    /// delivery. Spooling is part of the acceptance contract: the 250 is
    /// only sent after a durable write.
    #[arg(long, value_name = "DIR")]
    spool_dir: String,

    /// Local delivery root: one maildir per recipient address
    /// ({root}/{domain}/{local}/). Accepted messages are delivered here
    /// and retried from the spool until they succeed.
    #[arg(long, value_name = "DIR")]
    maildir_dir: String,

    /// Domains whose recipients we accept mail for (comma-separated;
    /// defaults to --domain only; superseded by --authority when given).
    /// Relay access is closed regardless of authentication.
    #[arg(long)]
    local_domains: String,

    /// Recipient authority file (JSON): the hosted-domain list, per-
    /// domain policy modes, and the address-to-mailbox mapping. The
    /// authoritative source for recipient policy; re-read on SIGHUP.
    /// Supersedes --local-domains when given. See the module
    /// docs in authority.rs for the schema.
    #[arg(long, value_name = "FILE")]
    authority: String,

    /// Unprivileged user to switch to right after binding the port, when
    /// started as root (required then: running as root without it is
    /// refused). Name or numeric uid.
    #[arg(long, value_name = "USER")]
    user: String,

    /// Group to switch to with --user (name or numeric gid; default: the
    /// user's primary group).
    #[arg(long, value_name = "GROUP")]
    group: String,

    /// On SIGTERM/SIGINT, how long sessions in progress may take to
    /// finish before the process exits (milliseconds, default 60000).
    #[arg(long, value_name = "MS")]
    shutdown_grace_ms: u64,

        /// The removed inline-credentials key. Parsed only so that an old
        /// config file is refused with a pointer to `auth-users-file`,
        /// rather than silently ignored (which would turn AUTH off). Not
        /// a flag.
        #[arg(skip)]
        auth_users: toml::Value,

        /// The removed inline sender-grants key. Parsed only so that an
        /// old config file is refused with a pointer to
        /// `auth-senders-file`, rather than silently ignored (which would
        /// leave every login unable to send). Not a flag.
        #[arg(skip)]
        auth_senders: toml::Value,
    }
}

/// Check the server's `domain`, which goes verbatim into the banner, EHLO
/// replies, `Received: by` and the `Authentication-Results:` authserv-id:
/// it must be a syntactic domain name (RFC 5321 rules, as for HELO; no
/// address literal), so it can't be empty, carry whitespace or CR/LF into
/// the wire, or defeat the forged-verdict stripper's authserv-id match.
fn validate_domain(domain: String) -> Result<String> {
    if domain.starts_with('[') || !mx::address::valid_helo(&domain) {
        anyhow::bail!("--domain {domain:?} is not a valid domain name");
    }
    Ok(domain)
}

/// The fully resolved configuration (CLI > file > built-in defaults):
/// the server's half and the policy's.
#[derive(Debug, Clone)]
pub struct Config {
    /// What the server uses: listeners, TLS, connection limits, the
    /// resolver, the service user.
    pub server: ServerConfig,
    /// What the stock policy (`mx`) uses: message and storage limits,
    /// AUTH, the stores, the recipient authority.
    pub mx: MxConfig,
}

/// The server's settings: what [`Startup`](crate::Startup) and
/// [`Server`](crate::Server) need.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Listen address (default 0.0.0.0).
    pub host: String,
    /// Listen port (default [`DEFAULT_PORT`]).
    pub port: u16,
    /// STARTTLS submission port, if enabled (normally 587).
    pub submission_port: Option<u16>,
    /// Implicit-TLS submission port, if enabled (normally 465).
    pub submissions_port: Option<u16>,
    /// This server's domain.
    pub domain: String,
    /// Whole-connection time limit (default
    /// [`DEFAULT_MAX_CONN_DURATION_MS`]).
    pub max_conn_duration_ms: u64,
    /// Per-read idle time limit (default 15 s).
    pub max_read_duration_ms: u64,
    /// Server-wide concurrent connections (default
    /// [`DEFAULT_MAX_CONNECTIONS`]).
    pub max_connections: u32,
    /// Concurrent connections per source IP (default 10).
    pub max_conn_per_ip: u32,
    /// New connections per source IP per 60 s window (default 60).
    pub max_conn_rate_per_ip: u32,
    /// PEM certificate for STARTTLS.
    pub tls_cert: Option<String>,
    /// PEM private key for STARTTLS.
    pub tls_key: Option<String>,
    /// DNS-over-TLS resolver address; always resolved (default 1.1.1.1).
    pub resolver: Ipv4Addr,
    /// Extra CA certificates (PEM file) trusted for the resolver, on top
    /// of the public roots; None trusts the public roots only.
    pub resolver_ca: Option<String>,
    /// Pipelined DoT connections to the resolver (default
    /// [`dns::DEFAULT_CONNECTIONS`]).
    pub dns_connections: usize,
    /// User to drop to after binding, when started as root.
    pub user: Option<String>,
    /// Group for `user` (default: the user's primary group).
    pub group: Option<String>,
    /// How long in-progress sessions may run after SIGTERM/SIGINT.
    pub shutdown_grace_ms: u64,
}

/// The stock policy's settings: what `compose` builds the session, the
/// stores and the authority from.
#[derive(Debug, Clone)]
pub struct MxConfig {
    /// Server-wide message size limit (default [`DEFAULT_MAX_DATA_BYTES`]).
    pub max_data_bytes: usize,
    /// Default per-mailbox storage quota (default
    /// [`DEFAULT_MAILBOX_QUOTA_BYTES`]), for mailboxes the authority sets
    /// none for; `None` when set to 0.
    pub mailbox_quota_bytes: Option<u64>,
    /// Free-space floor for the spool and maildir filesystems (default
    /// [`DEFAULT_MIN_FREE_DISK_BYTES`]); `None` when set to 0.
    pub min_free_disk_bytes: Option<u64>,
    /// Refused recipients per connection (default
    /// [`limit::DEFAULT_REFUSED_RCPT_PER_SESSION`]; 0: no limit).
    pub max_refused_rcpt_per_session: u32,
    /// Refused recipients per source IP per window (default
    /// [`limit::DEFAULT_REFUSED_RCPT_PER_IP`]; 0: no limit).
    pub max_refused_rcpt_per_ip: u32,
    /// Concurrent DNS-backed checks per source IP (default
    /// [`limit::DEFAULT_DNS_PER_IP`]).
    pub max_dns_per_ip: usize,
    /// AUTH credentials file (see `mx::auth::AuthConfig::load`); reloaded
    /// on SIGHUP.
    pub auth_users_file: Option<String>,
    /// Sender grants file for AUTH logins (`mx::auth::SenderGrants`);
    /// reloaded on SIGHUP with the credentials.
    pub auth_senders_file: Option<String>,
    /// Queue directory for accepted messages (default
    /// [`DEFAULT_SPOOL_DIR`]).
    pub spool_dir: String,
    /// Local delivery root (default [`DEFAULT_MAILDIR_DIR`]).
    pub maildir_dir: String,
    /// Comma-separated hosted domains for the static authority; None
    /// means the server's `domain` only.
    pub local_domains: Option<String>,
    /// Recipient authority file; None uses the static fallback built
    /// from `local_domains`.
    pub authority: Option<String>,
}

/// The default DNS-over-TLS resolver.
pub const DEFAULT_RESOLVER: &str = "1.1.1.1";

/// The default listening port: 25, the MX port (RFC 5321 §4.5.4.2).
/// Binding it needs root or `CAP_NET_BIND_SERVICE`; as root, `--user` is
/// required so privileges are dropped right after binding. Use
/// `--port 2525` to test as an ordinary user.
pub const DEFAULT_PORT: u16 = 25;

/// The default per-message size limit: 10 MiB, in line with Postfix's
/// 10,240,000-byte `message_size_limit` default. Large enough for typical
/// attachments after base64 inflation; raise it (and size memory: a
/// session buffers about twice this during DATA, see DEPLOYMENT.md) for
/// more. Hosted domains can set a lower limit of
/// their own (`max-message-bytes` in the authority file).
pub const DEFAULT_MAX_DATA_BYTES: usize = 10 * 1024 * 1024;

/// The default per-mailbox storage quota: 10 MiB, deliberately small until
/// the server has run live. Mailboxes and domains can set their own in the
/// authority file (`quota-bytes`).
pub const DEFAULT_MAILBOX_QUOTA_BYTES: u64 = 10 * 1024 * 1024;

/// The default free-space floor for the spool and maildir filesystems:
/// 1 GiB, enough headroom for mail already accepted to be delivered.
pub const DEFAULT_MIN_FREE_DISK_BYTES: u64 = 1024 * 1024 * 1024;

/// The default whole-connection time limit: 5 minutes. RFC 5321
/// §4.5.3.2 recommends a 3-minute timeout per DATA block and 10 minutes
/// for end-of-data, but this cap covers a whole session (TLS, envelope,
/// DATA, the checks) and is the backstop against clients that keep a slot
/// with slow, valid traffic. 5 minutes fits a 10 MiB message (about 84
/// Mbit) over a link of about 350 kbit/s or faster, after the DNS checks
/// (at most about 20 s each for HELO SPF, MAIL SPF and end-of-data);
/// per-read idleness is limited separately by `max-read-duration-ms`.
pub const DEFAULT_MAX_CONN_DURATION_MS: u64 = 5 * 60 * 1000;

/// The default server-wide connection limit: 100, the same as Postfix's
/// `default_process_limit`. Each session can buffer up to about twice
/// `max-data-bytes` during DATA, so 100 × 2 × 10 MiB
/// bounds message buffers at about 2 GiB in the worst case; real
/// concurrency in DATA is far lower. Over the limit, connections get
/// `421` and retry.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 100;

/// The default shutdown grace period: 60 s. After SIGTERM/SIGINT, idle
/// sessions get `421` at once and sessions mid-message finish theirs;
/// whatever is still running after this long is closed. Below systemd's
/// default `TimeoutStopSec` (90 s), so mailserv exits on its own terms.
pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 60 * 1000;

/// The default spool directory. Absolute, so it never depends on the
/// working directory (systemd's default is `/`).
pub const DEFAULT_SPOOL_DIR: &str = "/var/lib/mailserv/spool";

/// The default maildir root. Absolute for the same reason.
pub const DEFAULT_MAILDIR_DIR: &str = "/var/lib/mailserv/maildir";

/// Read the config file named by `args` (if any) and resolve it with
/// `args` (see `resolve_config`).
///
/// Returns the fully resolved [`Config`].
///
/// # Errors
///
/// The config file can't be read or isn't valid TOML for [`Settings`],
/// or `resolve_config` fails.
pub async fn load(args: Args) -> Result<Config> {
    let file_settings = match &args.config {
        Some(path) => {
            let raw = tokio::fs::read_to_string(path)
                .await
                .map_err(|e| anyhow::anyhow!("cannot read config file {path}: {e}"))?;
            toml::from_str(&raw).map_err(|e| anyhow::anyhow!("invalid config file {path}: {e}"))?
        }
        None => Settings::default(),
    };
    resolve_config(args, file_settings)
}

/// Merge the `cli` flags over the `file` settings over built-in
/// defaults.
///
/// Returns the fully resolved [`Config`].
///
/// # Errors
///
/// No domain is configured, `max-dns-per-ip` is 0, `dns-connections` is
/// outside `1..=dns::MAX_CONNECTIONS`, a group is given without a user,
/// the file uses the removed `auth-users` or `auth-senders` key, the
/// static authority is
/// used on a privileged port, or the listeners are inconsistent (see
/// [`check_listeners`]).
pub(crate) fn resolve_config(cli: Args, file: Settings) -> Result<Config> {
    let s = cli.settings.or(file);
    if s.auth_users.is_some() {
        anyhow::bail!(
            "the auth-users config key has been removed: put one user:hash line per login \
             (hash from `mailserv hash-password`) in a file readable only by root or the \
             service user, and set auth-users-file"
        );
    }
    if s.auth_senders.is_some() {
        anyhow::bail!(
            "the auth-senders config key has been removed: put one user=grant|grant line per \
             login in a file and set auth-senders-file (it is re-read on SIGHUP)"
        );
    }
    let server = ServerConfig {
        host: s.host.unwrap_or_else(|| "0.0.0.0".to_string()),
        port: s.port.unwrap_or(DEFAULT_PORT),
        submission_port: s.submission_port,
        submissions_port: s.submissions_port,
        domain: s
            .domain
            .ok_or_else(|| anyhow::anyhow!("a domain is required (--domain or the config file)"))
            .and_then(validate_domain)?,
        max_conn_duration_ms: s
            .max_conn_duration_ms
            .unwrap_or(DEFAULT_MAX_CONN_DURATION_MS),
        max_read_duration_ms: s.max_read_duration_ms.unwrap_or(15 * 1000),
        max_connections: s.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
        max_conn_per_ip: s.max_conn_per_ip.unwrap_or(10),
        max_conn_rate_per_ip: s.max_conn_rate_per_ip.unwrap_or(60),
        tls_cert: s.tls_cert,
        tls_key: s.tls_key,
        resolver: s.resolver.unwrap_or_else(|| {
            DEFAULT_RESOLVER
                .parse()
                .expect("DEFAULT_RESOLVER is a valid IPv4 address")
        }),
        resolver_ca: s.resolver_ca,
        dns_connections: match s.dns_connections {
            None => dns::DEFAULT_CONNECTIONS,
            Some(n) if (1..=dns::MAX_CONNECTIONS).contains(&n) => n,
            Some(n) => anyhow::bail!(
                "dns-connections must be between 1 and {}, got {n}",
                dns::MAX_CONNECTIONS
            ),
        },
        group: match (s.group, s.user.is_some()) {
            (Some(_), false) => anyhow::bail!("--group requires --user"),
            (group, _) => group,
        },
        user: s.user,
        shutdown_grace_ms: s.shutdown_grace_ms.unwrap_or(DEFAULT_SHUTDOWN_GRACE_MS),
    };
    let mx = MxConfig {
        max_data_bytes: s.max_data_bytes.unwrap_or(DEFAULT_MAX_DATA_BYTES),
        // 0 disables either limit.
        mailbox_quota_bytes: Some(s.mailbox_quota_bytes.unwrap_or(DEFAULT_MAILBOX_QUOTA_BYTES))
            .filter(|&q| q > 0),
        min_free_disk_bytes: Some(s.min_free_disk_bytes.unwrap_or(DEFAULT_MIN_FREE_DISK_BYTES))
            .filter(|&q| q > 0),
        max_refused_rcpt_per_session: s
            .max_refused_rcpt_per_session
            .unwrap_or(limit::DEFAULT_REFUSED_RCPT_PER_SESSION),
        max_refused_rcpt_per_ip: s
            .max_refused_rcpt_per_ip
            .unwrap_or(limit::DEFAULT_REFUSED_RCPT_PER_IP),
        max_dns_per_ip: match s.max_dns_per_ip {
            None => limit::DEFAULT_DNS_PER_IP,
            Some(0) => anyhow::bail!("max-dns-per-ip must be at least 1"),
            Some(n) => n,
        },
        auth_users_file: s.auth_users_file,
        auth_senders_file: s.auth_senders_file,
        spool_dir: s.spool_dir.unwrap_or_else(|| DEFAULT_SPOOL_DIR.to_string()),
        maildir_dir: s
            .maildir_dir
            .unwrap_or_else(|| DEFAULT_MAILDIR_DIR.to_string()),
        local_domains: s.local_domains,
        authority: s.authority,
    };
    let config = Config { server, mx };
    // The static fallback (no authority file) accepts every local-part
    // at a hosted domain. On a privileged SMTP port — the production MX,
    // bound as root or with CAP_NET_BIND_SERVICE — that is never an
    // acceptable configuration, so it is a startup error, not a log line
    // an operator might miss (AUDIT W1/P4). Unprivileged ports keep the
    // documented testing fallback, warned about at startup.
    if config.mx.authority.is_none() && config.server.port < 1024 {
        anyhow::bail!(
            "port {} is a privileged SMTP port: --authority is required there \
             (without it the static fallback accepts every local-part). \
             Set authority, or use an unprivileged port (e.g. 2525) for testing",
            config.server.port
        );
    }
    check_listeners(&config)?;
    Ok(config)
}

/// Check that the submission listeners in `config` can work: each needs
/// a TLS certificate and key and a credentials file (AUTH is what they
/// are for), and no two listeners may share a port.
///
/// # Errors
///
/// A submission port without TLS or without `auth-users-file`, or a
/// port used twice.
pub(crate) fn check_listeners(config: &Config) -> Result<()> {
    let submission = [
        ("submission-port", config.server.submission_port),
        ("submissions-port", config.server.submissions_port),
    ];
    for (name, port) in submission {
        if port.is_none() {
            continue;
        }
        if config.server.tls_cert.is_none() || config.server.tls_key.is_none() {
            anyhow::bail!("{name} needs tls-cert and tls-key");
        }
        if config.mx.auth_users_file.is_none() {
            anyhow::bail!("{name} needs auth-users-file (submission requires AUTH)");
        }
    }
    let mut ports = vec![("port", config.server.port)];
    ports.extend(submission.iter().filter_map(|&(n, p)| p.map(|p| (n, p))));
    for (i, (name, port)) in ports.iter().enumerate() {
        if let Some((other, _)) = ports[..i].iter().find(|(_, p)| p == port) {
            anyhow::bail!("{name} and {other} are both {port}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_file_parses_and_precedence_holds() {
        use clap::Parser as _;

        // kebab-case keys, all optional.
        let file: Settings = toml::from_str(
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
        assert_eq!(resolved.server.host, "127.0.0.1");
        assert_eq!(resolved.server.port, 2526);
        assert_eq!(resolved.server.domain, "file.example");
        assert_eq!(resolved.mx.max_data_bytes, 2048);
        assert_eq!(
            resolved.server.max_conn_duration_ms,
            DEFAULT_MAX_CONN_DURATION_MS
        );
        assert_eq!(resolved.server.tls_cert.as_deref(), Some("cert.pem"));
        // The resolver defaults to 1.1.1.1 when nothing is configured.
        assert_eq!(
            resolved.server.resolver,
            "1.1.1.1".parse::<Ipv4Addr>().unwrap()
        );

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
        assert_eq!(resolved.server.domain, "cli.example");
        assert_eq!(resolved.server.port, 2527);
        assert_eq!(resolved.mx.max_data_bytes, 4096);
        assert_eq!(
            resolved.server.resolver,
            "9.9.9.9".parse::<Ipv4Addr>().unwrap()
        );
        // File value survives where the CLI is silent.
        assert_eq!(resolved.server.tls_cert.as_deref(), Some("cert.pem"));

        // No domain anywhere is a hard error.
        assert!(resolve_config(Args::parse_from(["mailserv"]), Settings::default()).is_err());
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
        let resolved = resolve_config(args(&[]), Settings::default()).unwrap();
        assert_eq!(resolved.mx.max_dns_per_ip, limit::DEFAULT_DNS_PER_IP);
        let file: Settings = toml::from_str("max-dns-per-ip = 8").unwrap();
        assert_eq!(
            resolve_config(args(&[]), file.clone())
                .unwrap()
                .mx
                .max_dns_per_ip,
            8
        );
        assert_eq!(
            resolve_config(args(&["--max-dns-per-ip", "2"]), file)
                .unwrap()
                .mx
                .max_dns_per_ip,
            2
        );
        let err =
            resolve_config(args(&["--max-dns-per-ip", "0"]), Settings::default()).unwrap_err();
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

        let resolved = resolve_config(args(&[]), Settings::default()).unwrap();
        assert_eq!(resolved.server.dns_connections, dns::DEFAULT_CONNECTIONS);

        let file: Settings = toml::from_str("dns-connections = 4").unwrap();
        let resolved = resolve_config(args(&[]), file.clone()).unwrap();
        assert_eq!(resolved.server.dns_connections, 4);
        let resolved = resolve_config(args(&["--dns-connections", "3"]), file).unwrap();
        assert_eq!(resolved.server.dns_connections, 3);

        for bad in ["0", "17"] {
            let err =
                resolve_config(args(&["--dns-connections", bad]), Settings::default()).unwrap_err();
            assert!(err.to_string().contains("dns-connections"), "{err}");
        }
    }

    #[test]
    fn resolver_from_config_file_wins_over_default() {
        use clap::Parser as _;

        let file: Settings = toml::from_str(
            r#"
            domain = "file.example"
            port = 2525
            resolver = "8.8.8.8"
            "#,
        )
        .unwrap();
        let resolved = resolve_config(Args::parse_from(["mailserv"]), file).unwrap();
        assert_eq!(
            resolved.server.resolver,
            "8.8.8.8".parse::<Ipv4Addr>().unwrap()
        );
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

        let resolved = resolve_config(args(&[]), Settings::default()).unwrap();
        assert_eq!(resolved.server.resolver_ca, None);

        let file: Settings = toml::from_str(r#"resolver-ca = "/etc/ca/file.pem""#).unwrap();
        let resolved = resolve_config(args(&[]), file.clone()).unwrap();
        assert_eq!(
            resolved.server.resolver_ca.as_deref(),
            Some("/etc/ca/file.pem")
        );

        let resolved = resolve_config(args(&["--resolver-ca", "/etc/ca/cli.pem"]), file).unwrap();
        assert_eq!(
            resolved.server.resolver_ca.as_deref(),
            Some("/etc/ca/cli.pem")
        );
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
            Settings::default(),
        )
        .unwrap();
        assert_eq!(resolved.server.port, 25);
        assert_eq!(resolved.mx.spool_dir, "/var/lib/mailserv/spool");
        assert_eq!(resolved.mx.maildir_dir, "/var/lib/mailserv/maildir");
        assert!(std::path::Path::new(&resolved.mx.spool_dir).is_absolute());
        assert!(std::path::Path::new(&resolved.mx.maildir_dir).is_absolute());
        assert_eq!(resolved.mx.max_data_bytes, 10 * 1024 * 1024);
        assert_eq!(resolved.mx.mailbox_quota_bytes, Some(10 * 1024 * 1024));
        assert_eq!(resolved.mx.min_free_disk_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(resolved.mx.max_refused_rcpt_per_session, 20);
        assert_eq!(resolved.mx.max_refused_rcpt_per_ip, 100);
        assert_eq!(resolved.server.max_conn_duration_ms, 300_000);
        assert_eq!(resolved.server.max_connections, 100);
        assert_eq!(resolved.server.shutdown_grace_ms, 60_000);
        assert_eq!(resolved.server.user, None);
        assert_eq!(resolved.server.group, None);
        assert_eq!(resolved.server.submission_port, None);
        assert_eq!(resolved.server.submissions_port, None);
    }

    /// The storage limits resolve CLI > file > default, and 0 disables
    /// each.
    #[test]
    fn storage_limit_resolution() {
        use clap::Parser as _;
        let file = Settings {
            mailbox_quota_bytes: Some(5000),
            min_free_disk_bytes: Some(0),
            ..Settings::default()
        };
        let resolved = resolve_config(
            Args::parse_from(["mailserv", "--domain", "d.example", "--port", "2525"]),
            file.clone(),
        )
        .unwrap();
        assert_eq!(resolved.mx.mailbox_quota_bytes, Some(5000));
        assert_eq!(
            resolved.mx.min_free_disk_bytes, None,
            "0 disables the check"
        );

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
        assert_eq!(resolved.mx.mailbox_quota_bytes, None);
        assert_eq!(resolved.mx.min_free_disk_bytes, Some(77));
    }

    /// Submission ports resolve CLI > file, and each needs TLS and a
    /// credentials file; no two listeners may share a port.
    #[test]
    fn submission_listener_requirements() {
        use clap::Parser as _;
        let resolve = |argv: &[&str], file: Settings| {
            let mut full = vec!["mailserv", "--domain", "d.example", "--port", "2525"];
            full.extend_from_slice(argv);
            resolve_config(Args::parse_from(full), file)
        };
        let tls = ["--tls-cert", "c.pem", "--tls-key", "k.pem"];
        let file = Settings {
            auth_users_file: Some("/etc/mailserv/users".into()),
            submissions_port: Some(465),
            ..Settings::default()
        };

        let ok = resolve(
            &[&tls[..], &["--submission-port", "587"]].concat(),
            file.clone(),
        )
        .unwrap();
        assert_eq!(ok.server.submission_port, Some(587));
        assert_eq!(ok.server.submissions_port, Some(465));

        let err = resolve(&["--submission-port", "587"], file.clone()).unwrap_err();
        assert!(
            err.to_string().contains("needs tls-cert and tls-key"),
            "{err}"
        );

        let no_auth = Settings {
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
        let file: Settings = toml::from_str(r#"auth-users-file = "/etc/a""#).unwrap();
        let resolved = resolve_config(args(&[]), file.clone()).unwrap();
        assert_eq!(resolved.mx.auth_users_file.as_deref(), Some("/etc/a"));
        let resolved = resolve_config(args(&["--auth-users-file", "/etc/b"]), file).unwrap();
        assert_eq!(resolved.mx.auth_users_file.as_deref(), Some("/etc/b"));

        let old: Settings = toml::from_str(r#"auth-users = "alice:secret""#).unwrap();
        let err = resolve_config(args(&[]), old).unwrap_err().to_string();
        assert!(err.contains("auth-users-file"), "{err}");
        assert!(!err.contains("secret"), "never echoes the old value: {err}");

        assert!(Args::try_parse_from(["mailserv", "--auth-users", "a:b"]).is_err());

        // Likewise the inline grants, now a file.
        let old: Settings = toml::from_str(r#"auth-senders = "alice=@example.org""#).unwrap();
        let err = resolve_config(args(&[]), old).unwrap_err().to_string();
        assert!(err.contains("auth-senders-file"), "{err}");
        assert!(Args::try_parse_from(["mailserv", "--auth-senders", "a=@b.example"]).is_err());
        let file: Settings = toml::from_str(r#"auth-senders-file = "/etc/s""#).unwrap();
        let resolved = resolve_config(args(&[]), file).unwrap();
        assert_eq!(resolved.mx.auth_senders_file.as_deref(), Some("/etc/s"));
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
        let file: Settings =
            toml::from_str("user = \"mailserv\"\ngroup = \"mail\"\nshutdown-grace-ms = 5000")
                .unwrap();
        let resolved = resolve_config(args(&[]), file.clone()).unwrap();
        assert_eq!(resolved.server.user.as_deref(), Some("mailserv"));
        assert_eq!(resolved.server.group.as_deref(), Some("mail"));
        assert_eq!(resolved.server.shutdown_grace_ms, 5000);

        let resolved = resolve_config(
            args(&["--user", "other", "--shutdown-grace-ms", "100"]),
            file,
        )
        .unwrap();
        assert_eq!(resolved.server.user.as_deref(), Some("other"));
        assert_eq!(resolved.server.shutdown_grace_ms, 100);

        let err = resolve_config(args(&["--group", "mail"]), Settings::default()).unwrap_err();
        assert!(err.to_string().contains("--group requires --user"), "{err}");
    }

    /// Flags and file keys come from one definition: every setting flag
    /// is a file key of the same name (the value here has the wrong type
    /// on purpose, so the error must be about the value, not the key),
    /// and `--config` itself is not a file key.
    #[test]
    fn every_flag_is_a_file_key() {
        use clap::CommandFactory as _;
        let mut names = 0;
        for arg in Args::command().get_arguments() {
            let Some(name) = arg.get_long() else { continue };
            if matches!(name, "config" | "help" | "version") {
                continue;
            }
            names += 1;
            let err = toml::from_str::<Settings>(&format!("{name} = [[]]"))
                .unwrap_err()
                .to_string();
            assert!(!err.contains("unknown field"), "{name}: {err}");
        }
        assert_eq!(names, 30);
        let err = toml::from_str::<Settings>(r#"config = "x.toml""#).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    /// The README's options table documents every flag, with its file
    /// key, so the table can't fall behind the definition.
    #[test]
    fn readme_documents_every_flag() {
        use clap::CommandFactory as _;
        let readme = include_str!("../../README.md");
        for arg in Args::command().get_arguments() {
            let Some(name) = arg.get_long() else { continue };
            if matches!(name, "config" | "help" | "version") {
                continue;
            }
            let row = format!("| `--{name}` / `{name}` |");
            assert!(readme.contains(&row), "README has no row {row}");
        }
    }

    /// AUDIT_20261126B F3 (Medium). `Settings` ignores unknown keys, so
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
                toml::from_str::<Settings>(bad).is_err(),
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
                Settings::default(),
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
            resolve_config(Args::parse_from(argv), Settings::default())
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
        let file: Settings =
            toml::from_str("authority = \"/etc/mailserv/authority.json\"").unwrap();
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
}
