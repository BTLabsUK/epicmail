//! mux/1 extension `push/1`: PushSet and PushClear (docs/mux-1.md section 10). Both apply to
//! mailboxes attached on this socket and answer after the rows are committed.

use std::time::{Duration, Instant};

use axum::extract::ws::WebSocket;
use serde_json::{json, Value};

use super::mux::mux_error;
use super::{ok, with_ref, Session};
use crate::clock::now_ms;

/// Push frames per socket per minute.
pub const PUSH_PER_MIN: u32 = 30;
/// A push_id: 43 characters of base64url (32 random bytes).
const PUSH_ID_LEN: usize = 43;

/// The mailbox keys of a frame's `mailboxes` array: at most `max`, all strings, not empty.
fn mailboxes_of(msg: &Value, max: usize) -> Option<Vec<String>> {
    let a = msg.get("mailboxes")?.as_array()?;
    if a.is_empty() || a.len() > max {
        return None;
    }
    a.iter().map(|v| v.as_str().map(String::from)).collect()
}

fn is_push_id(s: &str) -> bool {
    s.len() == PUSH_ID_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Session {
    /// One PushSet or PushClear frame on a socket that negotiated `push/1`.
    pub(super) async fn push_frame(&mut self, ws: &mut WebSocket, ty: &str, msg: &Value, r#ref: &Option<String>) {
        let Some(m) = self.mux.as_mut() else { return };
        if m.push_window.0.elapsed() >= Duration::from_secs(60) {
            m.push_window = (Instant::now(), 0);
        }
        m.push_window.1 += 1;
        if m.push_window.1 > PUSH_PER_MIN {
            let wait = Duration::from_secs(60).saturating_sub(m.push_window.0.elapsed()).as_secs().max(1);
            self.relay.limiter.refused("mux_push", self.ip);
            self.send(ws, mux_error("rate_limited", "Too many push frames.", r#ref, Some(wait))).await;
            return;
        }
        let Some(push) = self.relay.push().cloned() else {
            self.send(ws, mux_error("unknown_type", "Unknown frame type.", r#ref, None)).await;
            return;
        };
        let max = self.relay.cfg.limits.mux_mailboxes_per_socket as usize;
        let Some(keys) = mailboxes_of(msg, max) else {
            self.send(
                ws,
                mux_error("bad_frame", "mailboxes must be a list of 1 to the per-socket limit.", r#ref, None),
            )
            .await;
            return;
        };
        let attached: Vec<String> = keys.into_iter().filter(|k| m.attached.contains(k)).collect();
        let set = ty == "pushset";
        let push_id = if set {
            let gateway = msg.get("gateway").and_then(Value::as_str).unwrap_or_default();
            if !gateway.eq_ignore_ascii_case(&push.gateway_host) {
                self.send(ws, mux_error("push_gateway", "gateway is not this relay's push gateway.", r#ref, None))
                    .await;
                return;
            }
            let id = msg.get("push_id").and_then(Value::as_str).unwrap_or_default();
            if !is_push_id(id) {
                self.send(ws, mux_error("bad_frame", "push_id must be 43 characters of A-Z a-z 0-9 - _.", r#ref, None))
                    .await;
                return;
            }
            id.to_string()
        } else {
            String::new()
        };
        let done = if set {
            push.subs.set(attached.clone(), push_id, now_ms()).await
        } else {
            push.subs.clear(attached.clone()).await
        };
        if let Err(e) = done {
            crate::sampled!(error, error = %e, "push: writing subscriptions failed");
            self.send(ws, mux_error("internal", "Internal error; try again.", r#ref, None)).await;
            return;
        }
        let mut reply = with_ref(ok(), r#ref);
        if set {
            reply["push"] = json!(attached);
        }
        self.send(ws, reply).await;
    }
}
