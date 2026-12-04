//! Push hints (feature `push`, settings in `[push]`). A wallet that asked for it (`push/1`, see
//! docs/mux-1.md section 10) has a random push_id per mailbox. When mail is stored for such a
//! mailbox and is still unacknowledged after a short wait, the relay tells the push gateway the
//! push_id. The gateway wakes the phone; the relay never learns who or where the phone is, and
//! the gateway never learns the mailbox. This relay calls no other host.
//!
//! Rules, per mailbox (docs/architecture.md, "Push"):
//! - Only newly stored mail starts a notify (a duplicate post does not).
//! - One pending check at a time. It waits a random `delay_min_s..delay_max_s`; with no unacknowledged
//!   mail it ends. When a socket still holds the mailbox it waits on to `holder_check_s` after
//!   the mail arrived, so a socket that is alive collects first and a dead one still leads to a
//!   push.
//! - At most one notify per `min_interval_s`: a check that comes sooner waits for the interval.
//! - The gateway answers 202 (sent), 410 (unknown id: the row is deleted), anything else is
//!   counted and dropped. Nothing here blocks a post.

mod client;
mod config;
mod subs;

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::RngExt;
use tokio::sync::Semaphore;

pub use config::PushCfg;
pub use subs::Subs;

use crate::clock::now_ms;
use crate::logging::short;
use crate::relay::Relay;

/// Notifies in flight at once; more wait for a slot.
const MAX_IN_FLIGHT: usize = 16;
/// Mailboxes with a check waiting; beyond it new mail is not tracked (counted as `overload`).
const MAX_PENDING: usize = 20_000;

#[derive(Default)]
struct Mailbox {
    /// A check is waiting for this mailbox.
    pending: bool,
    /// When the last notify for it went out.
    last_sent: Option<Instant>,
}

pub struct Push {
    pub cfg: PushCfg,
    pub subs: Subs,
    /// The gateway host clients name in PushSet and the info document.
    pub gateway_host: String,
    client: client::Client,
    relay: Weak<Relay>,
    state: Mutex<HashMap<String, Mailbox>>,
    slots: Semaphore,
}

/// Why a notify attempt ended; the `result` label of `epicbox_push_notify_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Sent,
    Gone,
    Rejected,
    Failed,
    Overload,
    /// Log only: the mail was taken before the delay ran out, nothing was sent.
    Collected,
    /// Log only: held back by `min_interval_s`, looked at again later.
    Deferred,
}

impl Outcome {
    fn label(self) -> &'static str {
        match self {
            Outcome::Sent => "sent",
            Outcome::Gone => "gone",
            Outcome::Rejected => "rejected",
            Outcome::Failed => "failed",
            Outcome::Overload => "overload",
            Outcome::Collected => "collected",
            Outcome::Deferred => "deferred",
        }
    }
}

fn count(r: Outcome) {
    metrics::counter!("epicbox_push_notify_total", "result" => r.label()).increment(1);
}

/// One `push notify` line per decision. `trace` is set once a notify call was drawn.
fn log_notify(
    trace: Option<&str>,
    mailbox: &str,
    outcome: Outcome,
    status: Option<u16>,
    stored_ms: i64,
    gateway_ms: Option<u64>,
) {
    let waited_ms = (now_ms() - stored_ms).max(0);
    tracing::info!(trace = trace.map(tracing::field::display), mailbox = %short(mailbox), outcome = outcome.label(), status, waited_ms, gateway_ms, "push notify");
}

/// 8 random lower-case hex characters; the gateway and the app log the same value.
fn new_trace() -> String {
    format!("{:08x}", rand::rng().random::<u32>())
}

impl Push {
    /// Open the subscription store and the gateway client for `relay`.
    pub fn open(cfg: &PushCfg, store_path: &std::path::Path, relay: &Arc<Relay>) -> anyhow::Result<Arc<Self>> {
        let url = cfg.gateway_url()?;
        let db = cfg.db_path(store_path);
        let subs = Subs::open(&db)?;
        Ok(Arc::new(Self {
            gateway_host: cfg.gateway_host(),
            client: client::Client::new(&url)?,
            cfg: cfg.clone(),
            subs,
            relay: Arc::downgrade(relay),
            state: Mutex::new(HashMap::new()),
            slots: Semaphore::new(MAX_IN_FLIGHT),
        }))
    }

    /// Mail was newly stored for `mailbox`. Returns at once; the work runs in its own task.
    pub fn mail_stored(self: &Arc<Self>, mailbox: &str) {
        if self.subs.get(mailbox).is_none() {
            return;
        }
        let stored_at = now_ms();
        {
            let mut st = self.state.lock();
            if !st.contains_key(mailbox) && st.len() >= MAX_PENDING {
                count(Outcome::Overload);
                log_notify(None, mailbox, Outcome::Overload, None, stored_at, None);
                return;
            }
            let m = st.entry(mailbox.to_string()).or_default();
            if m.pending {
                // The waiting check looks at all unacknowledged mail, this one included.
                return;
            }
            m.pending = true;
        }
        let this = self.clone();
        let mailbox = mailbox.to_string();
        tokio::spawn(async move {
            this.check(&mailbox, stored_at).await;
            if let Some(m) = this.state.lock().get_mut(&mailbox) {
                m.pending = false;
            }
        });
    }

    /// The waiting part: sleep, look at the mailbox, notify when it still has mail.
    async fn check(&self, mailbox: &str, stored_at: i64) {
        let started = Instant::now();
        let delay = if self.cfg.delay_max_s > self.cfg.delay_min_s {
            rand::rng().random_range(self.cfg.delay_min_s..=self.cfg.delay_max_s)
        } else {
            self.cfg.delay_min_s
        };
        tokio::time::sleep(Duration::from_secs(delay)).await;
        let Some(relay) = self.relay.upgrade() else { return };
        match relay.store.has_unacked(mailbox, now_ms()).await {
            Ok(true) => {}
            Ok(false) => return log_notify(None, mailbox, Outcome::Collected, None, stored_at, None),
            Err(e) => {
                crate::sampled!(warn, mailbox = %short(mailbox), error = %e, "push: unacknowledged mail check failed");
                return;
            }
        }
        // A socket holds the mailbox: it had its chance to collect. Give it until holder_check_s
        // after the mail arrived, then look again; a dead socket leaves the mail unacknowledged.
        if relay.registry.push_target(mailbox).is_some() {
            let hold = Duration::from_secs(self.cfg.holder_check_s);
            if let Some(rest) = hold.checked_sub(started.elapsed()) {
                tokio::time::sleep(rest).await;
                match relay.store.has_unacked(mailbox, now_ms()).await {
                    Ok(true) => {}
                    Ok(false) => return log_notify(None, mailbox, Outcome::Collected, None, stored_at, None),
                    Err(e) => {
                        crate::sampled!(warn, mailbox = %short(mailbox), error = %e, "push: unacknowledged mail check failed");
                        return;
                    }
                }
            }
        }
        drop(relay);
        // At most one notify per min_interval_s.
        let interval = Duration::from_secs(self.cfg.min_interval_s);
        let last = self.state.lock().get(mailbox).and_then(|m| m.last_sent);
        if let Some(wait) = last.and_then(|t| interval.checked_sub(t.elapsed())) {
            log_notify(None, mailbox, Outcome::Deferred, None, stored_at, None);
            tokio::time::sleep(wait).await;
            // The mail may have been collected during the wait.
            let Some(relay) = self.relay.upgrade() else { return };
            if !matches!(relay.store.has_unacked(mailbox, now_ms()).await, Ok(true)) {
                return log_notify(None, mailbox, Outcome::Collected, None, stored_at, None);
            }
        }
        // The subscription may have been cleared or replaced while we waited.
        let Some(push_id) = self.subs.get(mailbox) else { return };
        if let Some(m) = self.state.lock().get_mut(mailbox) {
            m.last_sent = Some(Instant::now());
        }
        let trace = new_trace();
        let (result, status, gateway_ms, error) = self.post(mailbox, &push_id, &trace, stored_at).await;
        count(result);
        match error {
            Some(e) => tracing::info!(
                trace = %trace, mailbox = %short(mailbox), outcome = result.label(),
                waited_ms = (now_ms() - stored_at).max(0), gateway_ms, error = %e, "push notify"
            ),
            None => log_notify(Some(&trace), mailbox, result, status, stored_at, Some(gateway_ms)),
        }
    }

    /// One call to the gateway, and what its answer means for the subscription. Returns the
    /// outcome, the HTTP status, the call's time in ms (a wait for a free slot is not part of
    /// it) and the error text of a failed call.
    async fn post(
        &self,
        mailbox: &str,
        push_id: &str,
        trace: &str,
        stored_at: i64,
    ) -> (Outcome, Option<u16>, u64, Option<String>) {
        let Ok(_slot) = self.slots.acquire().await else {
            return (Outcome::Failed, None, 0, Some("push slots closed".into()));
        };
        let t = Instant::now();
        let res = self.client.notify(push_id, trace, stored_at).await;
        let ms = t.elapsed().as_millis() as u64;
        match res {
            Ok(202) => (Outcome::Sent, Some(202), ms, None),
            Ok(410) => {
                match self.subs.remove_if(mailbox.to_string(), push_id.to_string()).await {
                    Ok(true) => tracing::info!(mailbox = %short(mailbox), reason = "gone", "push subscription removed"),
                    Ok(false) => {}
                    Err(e) => crate::sampled!(warn, error = %e, "push: deleting a subscription failed"),
                }
                (Outcome::Gone, Some(410), ms, None)
            }
            Ok(status) => (Outcome::Rejected, Some(status), ms, None),
            Err(e) => (Outcome::Failed, None, ms, Some(format!("{e:#}"))),
        }
    }

    /// Housekeeping: delete subscriptions not refreshed for `expire_days`, forget idle state,
    /// and set the subscriptions gauge.
    pub async fn housekeeping(&self) {
        let before = now_ms() - i64::from(self.cfg.expire_days) * 86_400_000;
        match self.subs.prune(before).await {
            Ok(gone) if gone.is_empty() => {}
            Ok(gone) => {
                for m in gone.iter().take(50) {
                    tracing::info!(mailbox = %short(m), reason = "expired", "push subscription removed");
                }
                tracing::info!(subscriptions = gone.len(), "push: expired subscriptions deleted");
            }
            Err(e) => crate::sampled!(error, error = %e, "push: expiry failed"),
        }
        let interval = Duration::from_secs(self.cfg.min_interval_s);
        self.state.lock().retain(|_, m| m.pending || m.last_sent.is_some_and(|t| t.elapsed() < interval));
        metrics::gauge!("epicbox_push_subscriptions").set(self.subs.count() as f64);
    }
}
