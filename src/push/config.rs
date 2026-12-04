//! `[push]`: the settings of the push feature.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use serde::Deserialize;
use url::{Host, Url};

/// `[push]`: tell a push gateway that mail is waiting for a mailbox whose wallet asked for it
/// (`push/1`, docs/mux-1.md section 10). The gateway is the only host this relay calls.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PushCfg {
    /// Base URL of the gateway, e.g. `https://push.example.org`. HTTPS, or `http://` to a
    /// loopback address (tests). The relay posts to `<gateway>/v1/notify`.
    pub gateway: String,
    /// The subscription database (its own SQLite file). Default: `epicmail-push.db` next to
    /// the store file.
    pub db: Option<PathBuf>,
    /// A notify waits a random time between `delay_min_s` and `delay_max_s` seconds after the
    /// mail is stored, so a wallet that is awake collects it first.
    pub delay_min_s: u64,
    pub delay_max_s: u64,
    /// Seconds to wait when a socket holds the mailbox: that socket collects the mail, and a
    /// notify follows only if the mail is still unacknowledged after this time.
    pub holder_check_s: u64,
    /// At most one notify per mailbox in this many seconds.
    pub min_interval_s: u64,
    /// Subscriptions not refreshed by a PushSet for this many days are deleted.
    pub expire_days: u32,
}

impl Default for PushCfg {
    fn default() -> Self {
        Self {
            gateway: String::new(),
            db: None,
            delay_min_s: 3,
            delay_max_s: 10,
            holder_check_s: 30,
            min_interval_s: 60,
            expire_days: 30,
        }
    }
}

/// Longest wait any of the timing settings may have.
const MAX_WAIT_S: u64 = 3600;

impl PushCfg {
    /// Checks the values serde cannot: the gateway URL and the ranges.
    pub fn validate(&self) -> Result<()> {
        if self.gateway.is_empty() {
            bail!("push.gateway must be set (the gateway's base URL)");
        }
        self.gateway_url()?;
        if self.delay_min_s > self.delay_max_s {
            bail!("push.delay_min_s must not exceed push.delay_max_s");
        }
        for (name, v) in [
            ("delay_max_s", self.delay_max_s),
            ("holder_check_s", self.holder_check_s),
            ("min_interval_s", self.min_interval_s),
        ] {
            if v > MAX_WAIT_S {
                bail!("push.{name} must be at most {MAX_WAIT_S}");
            }
        }
        if self.expire_days == 0 {
            bail!("push.expire_days must be at least 1");
        }
        Ok(())
    }

    /// The parsed gateway URL: https, or http to loopback; no credentials, query or fragment.
    pub fn gateway_url(&self) -> Result<Url> {
        let u = Url::parse(&self.gateway).map_err(|e| anyhow::anyhow!("push.gateway is not a URL: {e}"))?;
        let loopback = match u.host() {
            Some(Host::Ipv4(a)) => a.is_loopback(),
            Some(Host::Ipv6(a)) => a.is_loopback(),
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            None => bail!("push.gateway has no host"),
        };
        match u.scheme() {
            "https" => {}
            "http" if loopback => {}
            "http" => bail!("push.gateway must be https:// (http:// only to a loopback address)"),
            _ => bail!("push.gateway must start with https://"),
        }
        if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
            bail!("push.gateway must not hold credentials, a query or a fragment");
        }
        Ok(u)
    }

    /// The gateway name clients put in PushSet and the info document: the host, with `:port`
    /// when the URL names a port other than the scheme's.
    pub fn gateway_host(&self) -> String {
        let Ok(u) = self.gateway_url() else { return String::new() };
        let host = u.host_str().unwrap_or_default().to_ascii_lowercase();
        match u.port() {
            Some(p) => format!("{host}:{p}"),
            None => host,
        }
    }

    /// The subscription file: `db`, or `epicmail-push.db` in the store file's directory.
    pub fn db_path(&self, store_path: &Path) -> PathBuf {
        self.db.clone().unwrap_or_else(|| store_path.with_file_name("epicmail-push.db"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(gateway: &str) -> PushCfg {
        PushCfg { gateway: gateway.into(), ..Default::default() }
    }

    #[test]
    fn defaults_and_gateway_rules() {
        assert!(PushCfg::default().validate().is_err(), "an empty gateway is refused");
        assert!(cfg("https://push.example.org").validate().is_ok());
        assert!(cfg("https://push.example.org:8443/base").validate().is_ok());
        assert!(cfg("http://127.0.0.1:9000").validate().is_ok());
        assert!(cfg("http://[::1]:9000").validate().is_ok());
        assert!(cfg("http://localhost:9000").validate().is_ok());
        for bad in [
            "http://push.example.org",
            "http://10.0.0.5:9000",
            "ftp://push.example.org",
            "push.example.org",
            "https://user:pw@push.example.org",
            "https://push.example.org/?x=1",
            "https://push.example.org/#f",
        ] {
            assert!(cfg(bad).validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn ranges() {
        let mut c = cfg("https://push.example.org");
        c.delay_min_s = 11;
        assert!(c.validate().unwrap_err().to_string().contains("delay_min_s"));
        let mut c = cfg("https://push.example.org");
        c.expire_days = 0;
        assert!(c.validate().is_err());
        let mut c = cfg("https://push.example.org");
        c.holder_check_s = 7200;
        assert!(c.validate().is_err());
    }

    #[test]
    fn host_and_db_path() {
        assert_eq!(cfg("https://Push.Example.org/").gateway_host(), "push.example.org");
        assert_eq!(cfg("http://127.0.0.1:9000").gateway_host(), "127.0.0.1:9000");
        let store = Path::new("/var/lib/epicmail/epicmail.db");
        assert_eq!(cfg("https://a.example").db_path(store), Path::new("/var/lib/epicmail/epicmail-push.db"));
        let mut c = cfg("https://a.example");
        c.db = Some("/x/p.db".into());
        assert_eq!(c.db_path(store), Path::new("/x/p.db"));
    }

    #[test]
    fn parses_from_toml_and_refuses_unknown_keys() {
        let c: PushCfg = toml::from_str("gateway = \"https://a.example\"\ndelay_max_s = 12\n").unwrap();
        assert_eq!(
            (c.delay_min_s, c.delay_max_s, c.holder_check_s, c.min_interval_s, c.expire_days),
            (3, 12, 30, 60, 30)
        );
        assert!(toml::from_str::<PushCfg>("gatewy = \"x\"").is_err());
    }
}
