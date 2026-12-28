// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS 15 Sequoia system integration logic (`#![forbid(unsafe_code)]`):
//! - Bounded, TTL-checked handoff envelopes for `FinderShareExtension.appex`,
//!   Finder `NSServices`, and Dock icon drops;
//! - Privacy-hardened background notification planning (`UNUserNotificationCenter`);
//! - Single-source keep-awake (`IOPMAssertion`, `#340`) and graceful quit policy.

use std::collections::{HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};

use serde_json::{Value, json};

use crate::{
    FinderShareBatch, MacLinkOutcome, MacLocalizationBundle, MacSendTextCheck, WindowActivity,
    handle_macos_open_url, inspect_send_text, validate_finder_file_urls,
};

/// Schema version for on-disk / App Group handoff JSON payloads.
pub const HANDOFF_SCHEMA_VERSION: u64 = 1;

/// Hard upper bound on serialized handoff JSON payload size (`2 MiB`, giving
/// `1 MiB` of JSON envelope and escaping headroom above [`totaldrop_core::MAX_TEXT`]).
pub const MAX_HANDOFF_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of Finder / Dock / Services items accepted in one handoff batch.
pub const MAX_HANDOFF_ITEMS: usize = 10_000;

/// Maximum age in seconds before an unconsumed handoff envelope expires.
pub const HANDOFF_TTL_SECS: u64 = 120;

/// Maximum tolerated forward clock skew for a handoff envelope timestamp.
pub const MAX_FUTURE_SKEW_SECS: u64 = 60;

/// Maximum length of an accepted handoff envelope `nonce` string.
const MAX_HANDOFF_NONCE_LEN: usize = 128;

/// Maximum number of accepted handoff nonces retained for in-process replay deduplication.
const MAX_REPLAY_CACHE_ENTRIES: usize = 256;

/// Maximum notification body characters displayed by Notification Center.
const MAX_NOTIFICATION_BODY_CHARS: usize = 240;

struct NonceReplayCache {
    order: VecDeque<String>,
    seen: HashSet<String>,
}

impl NonceReplayCache {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(MAX_REPLAY_CACHE_ENTRIES),
            seen: HashSet::with_capacity(MAX_REPLAY_CACHE_ENTRIES),
        }
    }

    fn is_seen(&self, nonce: &str) -> bool {
        self.seen.contains(nonce)
    }

    /// Returns `true` if `nonce` is fresh and records it; `false` on replay.
    fn record_if_fresh(&mut self, nonce: &str) -> bool {
        if self.seen.contains(nonce) {
            return false;
        }
        if self.order.len() >= MAX_REPLAY_CACHE_ENTRIES
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        let owned = nonce.to_owned();
        self.order.push_back(owned.clone());
        self.seen.insert(owned);
        true
    }
}

static HANDOFF_REPLAY_CACHE: LazyLock<Mutex<NonceReplayCache>> =
    LazyLock::new(|| Mutex::new(NonceReplayCache::new()));

fn is_handoff_nonce_seen(nonce: &str) -> bool {
    let cache = HANDOFF_REPLAY_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.is_seen(nonce)
}

fn record_handoff_nonce(nonce: &str) -> bool {
    let mut cache = HANDOFF_REPLAY_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.record_if_fresh(nonce)
}

fn generate_handoff_nonce() -> Result<String, &'static str> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|_| "random_failed")?;
    let mut hex = String::with_capacity(32);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Kind of external payload handed off to the main macOS app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacHandoffKind {
    /// Local `file://` URLs from Finder Share Extension, Services, or Dock drop.
    Files,
    /// Plain text from Finder Share Extension or macOS Services.
    Text,
    /// `totaldrop://r/...` or `https://totaldrop.app/r#...` transfer link.
    Url,
}

impl MacHandoffKind {
    /// Canonical wire string for this handoff kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Text => "text",
            Self::Url => "url",
        }
    }

    /// Parses a handoff kind tag.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "files" => Some(Self::Files),
            "text" => Some(Self::Text),
            "url" => Some(Self::Url),
            _ => None,
        }
    }
}

/// Structured routing outcome from [`ingest_handoff_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacHandoffOutcome {
    /// Switch to Send (files) with the validated Finder batch.
    OpenSendFiles {
        /// Validated batch including normalized names, sizes, and optional skip notice.
        batch: FinderShareBatch,
    },
    /// Switch to Send (text) with validated inline text.
    OpenSendText {
        /// Raw UTF-8 text payload ready for Send mode.
        text: String,
        /// Send-text inspection result (Bidi warning, preview truncation flag).
        check: MacSendTextCheck,
    },
    /// Switch to Receive and pre-fill the normalized transfer code (T19: never auto-connect).
    OpenReceive {
        /// English display form (`7-harbor-rocket`).
        display_code: String,
        /// Canonical numeric form (`7-840-1499`).
        canonical_code: String,
        /// Canonical Universal Link (`https://totaldrop.app/r#7-harbor-rocket`).
        universal_link: String,
    },
    /// Window is currently busy; display a non-destructive localized notice.
    Busy {
        /// Localized `shareBusy` or `linkBusy` message.
        message: String,
    },
    /// Handoff envelope exceeded [`HANDOFF_TTL_SECS`] and was discarded safely.
    Expired,
    /// Envelope was malformed, oversized, or contained no valid entries.
    Rejected {
        /// Machine-readable rejection reason for tests and diagnostics.
        reason: &'static str,
        /// Localized user-facing notice, if appropriate.
        message: Option<String>,
    },
}

/// Encodes a bounded, versioned JSON handoff envelope for `FinderShareExtension`,
/// macOS Services, or Dock drops.
///
/// # Errors
///
/// Returns a static diagnostic key if the payload is empty, exceeds
/// [`MAX_HANDOFF_ITEMS`], exceeds [`totaldrop_core::MAX_TEXT`], or serializes
/// beyond [`MAX_HANDOFF_BYTES`].
pub fn encode_handoff_envelope(
    kind: MacHandoffKind,
    items: &[String],
    text: Option<&str>,
    url: Option<&str>,
    now_unix_secs: u64,
) -> Result<String, &'static str> {
    let nonce = generate_handoff_nonce()?;

    let payload = match kind {
        MacHandoffKind::Files => {
            if items.is_empty() {
                return Err("empty_items");
            }
            if items.len() > MAX_HANDOFF_ITEMS {
                return Err("too_many_items");
            }
            json!({
                "version": HANDOFF_SCHEMA_VERSION,
                "created_unix_secs": now_unix_secs,
                "nonce": nonce,
                "kind": kind.as_str(),
                "items": items,
            })
        }
        MacHandoffKind::Text => {
            let body = text.unwrap_or_default();
            if body.is_empty() {
                return Err("empty_text");
            }
            if u64::try_from(body.len()).unwrap_or(u64::MAX) > totaldrop_core::MAX_TEXT {
                return Err("text_too_long");
            }
            json!({
                "version": HANDOFF_SCHEMA_VERSION,
                "created_unix_secs": now_unix_secs,
                "nonce": nonce,
                "kind": kind.as_str(),
                "text": body,
            })
        }
        MacHandoffKind::Url => {
            let raw_url = url.map(str::trim).unwrap_or_default();
            if raw_url.is_empty() {
                return Err("empty_url");
            }
            json!({
                "version": HANDOFF_SCHEMA_VERSION,
                "created_unix_secs": now_unix_secs,
                "nonce": nonce,
                "kind": kind.as_str(),
                "url": raw_url,
            })
        }
    };

    let serialized = serde_json::to_string(&payload).map_err(|_| "serialize_failed")?;
    if serialized.len() > MAX_HANDOFF_BYTES {
        return Err("payload_too_large");
    }
    Ok(serialized)
}

/// Parses, bounds-checks, TTL-checks, replay-checks, and routes a handoff JSON
/// envelope strictly in Rust.
#[must_use]
pub fn ingest_handoff_envelope(
    raw_json: &str,
    activity: WindowActivity,
    now_unix_secs: u64,
    verify_on_disk: bool,
    bundle: &MacLocalizationBundle,
) -> MacHandoffOutcome {
    if raw_json.is_empty() {
        return MacHandoffOutcome::Rejected {
            reason: "empty_payload",
            message: None,
        };
    }
    if raw_json.len() > MAX_HANDOFF_BYTES {
        return MacHandoffOutcome::Rejected {
            reason: "payload_too_large",
            message: Some(bundle.text("sendAddFailed")),
        };
    }

    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw_json) else {
        return MacHandoffOutcome::Rejected {
            reason: "invalid_json",
            message: Some(bundle.text("sendAddFailed")),
        };
    };

    let Some(version) = map.get("version").and_then(Value::as_u64) else {
        return MacHandoffOutcome::Rejected {
            reason: "missing_version",
            message: None,
        };
    };
    if version != HANDOFF_SCHEMA_VERSION {
        return MacHandoffOutcome::Rejected {
            reason: "unsupported_version",
            message: None,
        };
    }

    let Some(created_unix_secs) = map.get("created_unix_secs").and_then(Value::as_u64) else {
        return MacHandoffOutcome::Rejected {
            reason: "missing_timestamp",
            message: None,
        };
    };
    if now_unix_secs.saturating_sub(created_unix_secs) > HANDOFF_TTL_SECS
        || created_unix_secs > now_unix_secs.saturating_add(MAX_FUTURE_SKEW_SECS)
    {
        return MacHandoffOutcome::Expired;
    }

    let Some(nonce) = map.get("nonce").and_then(Value::as_str) else {
        return MacHandoffOutcome::Rejected {
            reason: "missing_nonce",
            message: None,
        };
    };
    if nonce.is_empty()
        || nonce.len() > MAX_HANDOFF_NONCE_LEN
        || !nonce.bytes().all(|b| b.is_ascii_graphic())
    {
        return MacHandoffOutcome::Rejected {
            reason: "invalid_nonce",
            message: None,
        };
    }

    let Some(kind_str) = map.get("kind").and_then(Value::as_str) else {
        return MacHandoffOutcome::Rejected {
            reason: "missing_kind",
            message: None,
        };
    };
    let Some(kind) = MacHandoffKind::parse(kind_str) else {
        return MacHandoffOutcome::Rejected {
            reason: "unknown_kind",
            message: None,
        };
    };

    match kind {
        MacHandoffKind::Files => {
            let Some(arr) = map.get("items").and_then(Value::as_array) else {
                return MacHandoffOutcome::Rejected {
                    reason: "invalid_items",
                    message: Some(bundle.text("sendAddFailed")),
                };
            };
            if arr.len() > MAX_HANDOFF_ITEMS {
                return MacHandoffOutcome::Rejected {
                    reason: "too_many_items",
                    message: Some(bundle.text("sendAddFailed")),
                };
            }
            let mut raw_urls = Vec::with_capacity(arr.len());
            for entry in arr {
                let Some(url) = entry.as_str() else {
                    return MacHandoffOutcome::Rejected {
                        reason: "invalid_items",
                        message: Some(bundle.text("sendAddFailed")),
                    };
                };
                raw_urls.push(url.to_owned());
            }
            if raw_urls.is_empty() {
                return MacHandoffOutcome::Rejected {
                    reason: "empty_items",
                    message: Some(bundle.text("sendAddFailed")),
                };
            }
            if activity.can_accept_share() && is_handoff_nonce_seen(nonce) {
                return MacHandoffOutcome::Rejected {
                    reason: "replayed_nonce",
                    message: None,
                };
            }
            let batch = validate_finder_file_urls(&raw_urls, activity, verify_on_disk, bundle);
            if batch.busy {
                return MacHandoffOutcome::Busy {
                    message: batch.notice.unwrap_or_else(|| bundle.text("shareBusy")),
                };
            }
            if batch.accepted.is_empty() {
                return MacHandoffOutcome::Rejected {
                    reason: "no_valid_files",
                    message: batch.notice.or_else(|| Some(bundle.text("sendAddFailed"))),
                };
            }
            if !record_handoff_nonce(nonce) {
                return MacHandoffOutcome::Rejected {
                    reason: "replayed_nonce",
                    message: None,
                };
            }
            MacHandoffOutcome::OpenSendFiles { batch }
        }
        MacHandoffKind::Text => {
            if !activity.can_accept_share() {
                return MacHandoffOutcome::Busy {
                    message: bundle.text("shareBusy"),
                };
            }
            let Some(text) = map.get("text").and_then(Value::as_str) else {
                return MacHandoffOutcome::Rejected {
                    reason: "invalid_text",
                    message: Some(bundle.text("sendAddFailed")),
                };
            };
            if text.is_empty() {
                return MacHandoffOutcome::Rejected {
                    reason: "empty_text",
                    message: None,
                };
            }
            let check = inspect_send_text(text, bundle);
            if check.too_long {
                return MacHandoffOutcome::Rejected {
                    reason: "text_too_long",
                    message: check.too_long_message,
                };
            }
            if !record_handoff_nonce(nonce) {
                return MacHandoffOutcome::Rejected {
                    reason: "replayed_nonce",
                    message: None,
                };
            }
            MacHandoffOutcome::OpenSendText {
                text: text.to_owned(),
                check,
            }
        }
        MacHandoffKind::Url => {
            let Some(raw_url) = map.get("url").and_then(Value::as_str) else {
                return MacHandoffOutcome::Rejected {
                    reason: "invalid_url",
                    message: Some(bundle.text("errorInvalidCode")),
                };
            };
            match handle_macos_open_url(raw_url, activity, bundle) {
                MacLinkOutcome::OpenReceive {
                    display_code,
                    canonical_code,
                    universal_link,
                } => {
                    if !record_handoff_nonce(nonce) {
                        return MacHandoffOutcome::Rejected {
                            reason: "replayed_nonce",
                            message: None,
                        };
                    }
                    MacHandoffOutcome::OpenReceive {
                        display_code,
                        canonical_code,
                        universal_link,
                    }
                }
                MacLinkOutcome::Busy { message } => MacHandoffOutcome::Busy { message },
                MacLinkOutcome::Rejected => MacHandoffOutcome::Rejected {
                    reason: "invalid_url",
                    message: Some(bundle.text("errorInvalidCode")),
                },
            }
        }
    }
}

/// Transfer event category evaluated by [`plan_macos_notification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacNotificationEventKind {
    /// An incoming offer is awaiting user approval.
    OfferReady,
    /// A transfer finished and passed integrity verification.
    Done,
    /// A transfer failed or was declined/cancelled.
    Failed,
    /// Progress or intermediate state (never produces notifications).
    Other,
}

impl MacNotificationEventKind {
    /// Parses a notification event kind from FFI string input.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "offer_ready" => Self::OfferReady,
            "done" => Self::Done,
            "failed" => Self::Failed,
            _ => Self::Other,
        }
    }
}

/// Privacy-hardened macOS `UNUserNotificationCenter` delivery plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacNotificationPlan {
    /// Whether macOS should post a background notification.
    pub should_deliver: bool,
    /// Stable notification identifier for coalescing (`offer`, `done`, `failed`).
    pub identifier: &'static str,
    /// Bidi-safe localized notification title.
    pub title: String,
    /// Bidi-safe localized notification body (zero plaintext or raw technical leakage).
    pub body: String,
}

fn cap_notification_body(raw: &str, bundle: &MacLocalizationBundle) -> String {
    let clean = bundle.sanitize_filename(raw.trim());
    match clean.char_indices().nth(MAX_NOTIFICATION_BODY_CHARS) {
        Some((idx, _)) => format!("{}…", clean.get(..idx).unwrap_or_default()),
        None => clean,
    }
}

/// Computes a privacy-safe background notification plan for macOS:
/// - Suppresses all notifications while the app is foreground (`app_is_active`).
/// - Never notifies on progress ticks or waiting states (`Other`).
/// - Never leaks received plaintext contents or English technical errors.
/// - Reveals/neutralizes hidden Bidi and control characters via Rust.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn plan_macos_notification(
    event_kind: MacNotificationEventKind,
    is_sender: bool,
    is_text: bool,
    files_failed: u64,
    headline: Option<&str>,
    summary: Option<&str>,
    app_is_active: bool,
    bundle: &MacLocalizationBundle,
) -> MacNotificationPlan {
    if app_is_active || matches!(event_kind, MacNotificationEventKind::Other) {
        return MacNotificationPlan {
            should_deliver: false,
            identifier: "",
            title: String::new(),
            body: String::new(),
        };
    }

    match event_kind {
        MacNotificationEventKind::OfferReady => {
            let title = if is_text {
                bundle.text("receiveOfferText")
            } else {
                bundle.text("receiveOffer")
            };
            let body = if is_text {
                bundle.text("receiveOfferTextNote")
            } else {
                let raw_summary = summary.or(headline).unwrap_or_default();
                cap_notification_body(raw_summary, bundle)
            };
            MacNotificationPlan {
                should_deliver: true,
                identifier: "totaldrop.mac.offer",
                title: bundle.sanitize_filename(&title),
                body,
            }
        }
        MacNotificationEventKind::Done => {
            let title = if files_failed > 0 {
                bundle.text("errorOther")
            } else if is_sender {
                bundle.text("sendDone")
            } else if is_text {
                bundle.text("receiveTextDone")
            } else {
                bundle.text("receiveDone")
            };
            let body = if is_text {
                if is_sender {
                    bundle.text("sendTextDone")
                } else {
                    bundle.text("receiveTextDone")
                }
            } else {
                let raw_summary = summary.unwrap_or_default();
                let clean = cap_notification_body(raw_summary, bundle);
                if clean.is_empty() {
                    title.clone()
                } else {
                    clean
                }
            };
            MacNotificationPlan {
                should_deliver: true,
                identifier: "totaldrop.mac.done",
                title: bundle.sanitize_filename(&title),
                body,
            }
        }
        MacNotificationEventKind::Failed => {
            let raw_headline = headline
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| bundle.text("errorOther"));
            MacNotificationPlan {
                should_deliver: true,
                identifier: "totaldrop.mac.failed",
                title: "TotalDrop".to_owned(),
                body: cap_notification_body(&raw_headline, bundle),
            }
        }
        MacNotificationEventKind::Other => MacNotificationPlan {
            should_deliver: false,
            identifier: "",
            title: String::new(),
            body: String::new(),
        },
    }
}

/// Keep-awake (`IOPMAssertion`, `#340`) and graceful quit confirmation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacLifecyclePolicy {
    /// Whether `IOPMAssertion` idle-sleep prevention must be held.
    pub hold_wake_lock: bool,
    /// Localized sleep-assertion reason string (`keepAwakeReason`).
    pub wake_lock_reason: String,
    /// Whether `Cmd+Q` or closing the last window requires user confirmation.
    pub confirm_on_quit: bool,
    /// Localized quit confirmation dialog title (`cancelTransferTitle`).
    pub quit_title: Option<String>,
    /// Localized quit confirmation dialog body (`cancelTransferBody`).
    pub quit_body: Option<String>,
    /// Localized cancel-quit button label (`keepGoing`).
    pub keep_going_label: Option<String>,
    /// Localized confirm-stop button label (`stop`).
    pub stop_label: Option<String>,
}

/// Evaluates wake-lock and quit confirmation rules for a macOS transfer phase name.
#[must_use]
pub fn evaluate_lifecycle_policy(
    phase_name: &str,
    bundle: &MacLocalizationBundle,
) -> MacLifecyclePolicy {
    let active = matches!(
        phase_name.trim(),
        "preparing"
            | "waiting_for_receiver"
            | "waiting_for_accept"
            | "connecting"
            | "offer_pending"
            | "declining"
            | "transferring"
    );
    let wake_lock_reason = bundle.text("keepAwakeReason");
    if active {
        MacLifecyclePolicy {
            hold_wake_lock: true,
            wake_lock_reason,
            confirm_on_quit: true,
            quit_title: Some(bundle.text("cancelTransferTitle")),
            quit_body: Some(bundle.text("cancelTransferBody")),
            keep_going_label: Some(bundle.text("keepGoing")),
            stop_label: Some(bundle.text("stop")),
        }
    } else {
        MacLifecyclePolicy {
            hold_wake_lock: false,
            wake_lock_reason,
            confirm_on_quit: false,
            quit_title: None,
            quit_body: None,
            keep_going_label: None,
            stop_label: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    fn en() -> MacLocalizationBundle {
        MacLocalizationBundle::from_macos_preferences(&["en-US".to_owned()], Some("en_US"))
    }

    #[test]
    fn handoff_round_trips_files_text_and_url_and_enforces_ttl_and_busy() {
        let bundle = en();
        let now: u64 = 1_760_000_500;

        // Files round-trip with APFS NFD normalization and collision filtering.
        let files_json = encode_handoff_envelope(
            MacHandoffKind::Files,
            &[
                "file:///Users/ada/A/Cafe%CC%81.pdf".to_owned(),
                "file:///Users/ada/B/caf%C3%A9.pdf".to_owned(),
            ],
            None,
            None,
            now,
        )
        .unwrap();
        match ingest_handoff_envelope(&files_json, WindowActivity::Idle, now + 5, false, &bundle) {
            MacHandoffOutcome::OpenSendFiles { batch } => {
                assert_eq!(batch.accepted.len(), 1);
                assert_eq!(batch.accepted[0].normalized_name, "Café.pdf");
                assert_eq!(batch.skipped.len(), 1);
            }
            other => panic!("expected OpenSendFiles, got {other:?}"),
        }

        // Expired after HANDOFF_TTL_SECS.
        assert_eq!(
            ingest_handoff_envelope(
                &files_json,
                WindowActivity::Idle,
                now + HANDOFF_TTL_SECS + 1,
                false,
                &bundle
            ),
            MacHandoffOutcome::Expired
        );

        // Busy window preserves active session non-destructively.
        match ingest_handoff_envelope(
            &files_json,
            WindowActivity::TransferRunning,
            now + 1,
            false,
            &bundle,
        ) {
            MacHandoffOutcome::Busy { message } => assert!(!message.is_empty()),
            other => panic!("expected Busy, got {other:?}"),
        }

        // Text handoff with Bidi mark surfaces sendTextHidden warning.
        let text_json = encode_handoff_envelope(
            MacHandoffKind::Text,
            &[],
            Some("note\u{202E}rtl"),
            None,
            now,
        )
        .unwrap();
        match ingest_handoff_envelope(&text_json, WindowActivity::Idle, now, false, &bundle) {
            MacHandoffOutcome::OpenSendText { text, check } => {
                assert_eq!(text, "note\u{202E}rtl");
                assert!(check.has_hidden_controls);
            }
            other => panic!("expected OpenSendText, got {other:?}"),
        }

        // URL handoff routes to Receive.
        let url_json = encode_handoff_envelope(
            MacHandoffKind::Url,
            &[],
            None,
            Some("https://totaldrop.app/r#7-harbor-rocket"),
            now,
        )
        .unwrap();
        match ingest_handoff_envelope(&url_json, WindowActivity::Idle, now, false, &bundle) {
            MacHandoffOutcome::OpenReceive { display_code, .. } => {
                assert_eq!(display_code, "7-harbor-rocket");
            }
            other => panic!("expected OpenReceive, got {other:?}"),
        }
    }

    #[test]
    fn handoff_rejects_oversized_payload_and_bad_version() {
        let bundle = en();
        let huge = "a".repeat(MAX_HANDOFF_BYTES + 1);
        match ingest_handoff_envelope(&huge, WindowActivity::Idle, 1000, false, &bundle) {
            MacHandoffOutcome::Rejected { reason, .. } => assert_eq!(reason, "payload_too_large"),
            other => panic!("expected payload_too_large, got {other:?}"),
        }

        let bad_ver = r#"{"version":99,"created_unix_secs":1000,"kind":"url","url":"totaldrop://r/7-harbor-rocket"}"#;
        match ingest_handoff_envelope(bad_ver, WindowActivity::Idle, 1000, false, &bundle) {
            MacHandoffOutcome::Rejected { reason, .. } => {
                assert_eq!(reason, "unsupported_version");
            }
            other => panic!("expected unsupported_version, got {other:?}"),
        }
    }

    #[test]
    fn handoff_uses_csprng_nonces_rejects_replays_and_non_string_items() {
        let bundle = en();

        let enc1 = encode_handoff_envelope(
            MacHandoffKind::Text,
            &[],
            Some("hello"),
            None,
            1_760_000_000,
        )
        .unwrap();
        let enc2 = encode_handoff_envelope(
            MacHandoffKind::Text,
            &[],
            Some("hello"),
            None,
            1_760_000_000,
        )
        .unwrap();
        let v1: serde_json::Value = serde_json::from_str(&enc1).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&enc2).unwrap();
        let n1 = v1["nonce"].as_str().unwrap();
        let n2 = v2["nonce"].as_str().unwrap();
        assert_eq!(n1.len(), 32);
        assert!(n1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(n1, n2);

        // First idle ingest succeeds.
        match ingest_handoff_envelope(&enc1, WindowActivity::Idle, 1_760_000_005, false, &bundle) {
            MacHandoffOutcome::OpenSendText { text, .. } => assert_eq!(text, "hello"),
            other => panic!("expected OpenSendText, got {other:?}"),
        }

        // Second idle ingest of the exact same envelope is rejected as a replay.
        match ingest_handoff_envelope(&enc1, WindowActivity::Idle, 1_760_000_006, false, &bundle) {
            MacHandoffOutcome::Rejected { reason, .. } => assert_eq!(reason, "replayed_nonce"),
            other => panic!("expected replayed_nonce, got {other:?}"),
        }

        // Missing or malformed nonce is rejected.
        let missing_nonce = r#"{"version":1,"created_unix_secs":1000,"kind":"url","url":"totaldrop://r/7-harbor-rocket"}"#;
        match ingest_handoff_envelope(missing_nonce, WindowActivity::Idle, 1000, false, &bundle) {
            MacHandoffOutcome::Rejected { reason, .. } => assert_eq!(reason, "missing_nonce"),
            other => panic!("expected missing_nonce, got {other:?}"),
        }

        let bad_nonce = r#"{"version":1,"nonce":"not valid!","created_unix_secs":1000,"kind":"url","url":"totaldrop://r/7-harbor-rocket"}"#;
        match ingest_handoff_envelope(bad_nonce, WindowActivity::Idle, 1000, false, &bundle) {
            MacHandoffOutcome::Rejected { reason, .. } => assert_eq!(reason, "invalid_nonce"),
            other => panic!("expected invalid_nonce, got {other:?}"),
        }

        // Non-string entry in items array must be rejected instead of silently dropped.
        let bad_items = r#"{"version":1,"nonce":"deadbeef0123456789abcdef01234567","created_unix_secs":1000,"kind":"files","items":[123,"file:///Users/ada/Report.pdf"]}"#;
        match ingest_handoff_envelope(bad_items, WindowActivity::Idle, 1000, false, &bundle) {
            MacHandoffOutcome::Rejected { reason, .. } => assert_eq!(reason, "invalid_items"),
            other => panic!("expected invalid_items, got {other:?}"),
        }
    }

    #[test]
    fn notification_planner_suppresses_foreground_progress_and_plaintext_leakage() {
        let bundle = en();

        // Foreground app never posts notifications.
        let fg = plan_macos_notification(
            MacNotificationEventKind::Done,
            false,
            false,
            0,
            None,
            Some("Saved to TotalDrop"),
            true,
            &bundle,
        );
        assert!(!fg.should_deliver);

        // Progress / Other never posts notifications even in background.
        let prog = plan_macos_notification(
            MacNotificationEventKind::Other,
            true,
            false,
            0,
            None,
            Some("50%"),
            false,
            &bundle,
        );
        assert!(!prog.should_deliver);

        // Background received text NEVER leaks secret body text.
        let secret_text_done = plan_macos_notification(
            MacNotificationEventKind::Done,
            false,
            true,
            0,
            None,
            Some("SUPER_SECRET_PASSWORD_12345"),
            false,
            &bundle,
        );
        assert!(secret_text_done.should_deliver);
        assert!(!secret_text_done.body.contains("SUPER_SECRET_PASSWORD"));
        assert_eq!(secret_text_done.title, bundle.text("receiveTextDone"));

        // Partial batch failure must not claim a fully verified transfer in the title.
        let partial_done = plan_macos_notification(
            MacNotificationEventKind::Done,
            false,
            false,
            2,
            None,
            Some("1 file saved, 2 failed"),
            false,
            &bundle,
        );
        assert!(partial_done.should_deliver);
        assert_eq!(partial_done.title, bundle.text("errorOther"));
        assert_ne!(partial_done.title, bundle.text("receiveDone"));
        assert_eq!(partial_done.body, "1 file saved, 2 failed");

        // Background offer sanitizes Bidi spoofing in summary.
        let offer = plan_macos_notification(
            MacNotificationEventKind::OfferReady,
            false,
            false,
            0,
            None,
            Some("invoice\u{202E}fdp.app · 2 MB"),
            false,
            &bundle,
        );
        assert!(offer.should_deliver);
        assert!(offer.body.contains("<U+202E>"));
    }

    #[test]
    fn lifecycle_policy_matches_six_awake_and_three_idle_phases() {
        let bundle = en();
        for active_phase in [
            "preparing",
            "waiting_for_receiver",
            "waiting_for_accept",
            "connecting",
            "offer_pending",
            "declining",
            "transferring",
        ] {
            let p = evaluate_lifecycle_policy(active_phase, &bundle);
            assert!(p.hold_wake_lock, "{active_phase} must hold wake lock");
            assert!(p.confirm_on_quit, "{active_phase} must confirm on quit");
            assert!(p.quit_title.is_some());
            assert!(p.keep_going_label.is_some());
            assert!(p.stop_label.is_some());
        }
        for idle_phase in ["idle", "completed", "failed"] {
            let p = evaluate_lifecycle_policy(idle_phase, &bundle);
            assert!(!p.hold_wake_lock, "{idle_phase} must not hold wake lock");
            assert!(!p.confirm_on_quit, "{idle_phase} must not confirm on quit");
            assert!(p.quit_title.is_none());
        }
    }
}
