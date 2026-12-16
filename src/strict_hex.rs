//! The hex length checks the nostr crate no longer makes.
//!
//! nostr 0.45 decodes hex without checking its length. With faster-hex 2.x a
//! short value is zero-padded (an empty key becomes the all-zero key); with
//! faster-hex 0.10 anything past the expected length is dropped, so an event
//! with extra hex on its id, pubkey or sig still verifies. nostr 0.44 required
//! the exact length, so every key, id and event read from a peer, a relay or
//! an old file is checked here first.

use nostr::prelude::{Event, EventId, PublicKey, UnsignedEvent};
use serde_json::Value;

/// `s` is exactly `len` hex digits, in either case (as nostr 0.44 accepted).
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn field_is_hex(v: &Value, field: &str, len: usize) -> bool {
    v.get(field)
        .and_then(Value::as_str)
        .is_some_and(|s| is_hex(s, len))
}

/// A public key, only from exactly 64 hex digits.
pub(crate) fn public_key(s: &str) -> Option<PublicKey> {
    if is_hex(s, 64) {
        PublicKey::from_hex(s).ok()
    } else {
        None
    }
}

/// An event id, only from exactly 64 hex digits.
pub(crate) fn event_id(s: &str) -> Option<EventId> {
    if is_hex(s, 64) {
        EventId::from_hex(s).ok()
    } else {
        None
    }
}

/// An event, only if its id, pubkey and sig are hex of exactly the right length.
pub(crate) fn event(v: &Value) -> Option<Event> {
    if field_is_hex(v, "id", 64) && field_is_hex(v, "pubkey", 64) && field_is_hex(v, "sig", 128) {
        serde_json::from_value(v.clone()).ok()
    } else {
        None
    }
}

/// [`event`] from JSON bytes.
pub(crate) fn event_bytes(json: &[u8]) -> Option<Event> {
    event(&serde_json::from_slice(json).ok()?)
}

/// An unsigned event (a NIP-59 rumor): its pubkey, and its id if it names
/// one, must be exactly 64 hex digits.
pub(crate) fn unsigned_event(json: &str) -> Option<UnsignedEvent> {
    let v: Value = serde_json::from_str(json).ok()?;
    let id_ok = match v.get("id") {
        None | Some(Value::Null) => true,
        Some(_) => field_is_hex(&v, "id", 64),
    };
    if id_ok && field_is_hex(&v, "pubkey", 64) {
        serde_json::from_value(v).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::{EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Keys, Kind};

    fn bad_forms(good: &str) -> Vec<String> {
        let len = good.len();
        vec![
            String::new(),
            good[..len - 2].to_string(),
            format!("{good}ab"),
            format!("{good}{good}"),
            format!("{}zz", &good[..len - 2]),
        ]
    }

    #[test]
    fn keys_and_ids_must_be_exactly_64_hex_digits() {
        let ev = EventBuilder::new(Kind::TextNote, "x")
            .finalize(&Keys::generate())
            .unwrap();
        assert_eq!(public_key(&ev.pubkey.to_hex()), Some(ev.pubkey));
        assert_eq!(
            public_key(&ev.pubkey.to_hex().to_uppercase()),
            Some(ev.pubkey)
        );
        assert_eq!(event_id(&ev.id.to_hex()), Some(ev.id));
        for bad in bad_forms(&ev.pubkey.to_hex()) {
            assert!(public_key(&bad).is_none(), "{bad:?}");
            assert!(event_id(&bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn events_need_exact_length_id_pubkey_and_sig() {
        let ev = EventBuilder::new(Kind::TextNote, "x")
            .finalize(&Keys::generate())
            .unwrap();
        let v = serde_json::to_value(&ev).unwrap();
        assert_eq!(event(&v).map(|e| e.id), Some(ev.id));
        assert_eq!(
            event_bytes(v.to_string().as_bytes()).map(|e| e.id),
            Some(ev.id)
        );
        for field in ["id", "pubkey", "sig"] {
            for bad in bad_forms(v[field].as_str().unwrap()) {
                let mut w = v.clone();
                w[field] = bad.clone().into();
                assert!(event(&w).is_none(), "{field} = {bad:?}");
                assert!(
                    event_bytes(w.to_string().as_bytes()).is_none(),
                    "{field} = {bad:?}"
                );
            }
        }
    }

    #[test]
    fn rumors_need_an_exact_length_pubkey_and_id() {
        let mut rumor = EventBuilder::new(Kind::Custom(4242), "x")
            .finalize_unsigned(Keys::generate().public_key());
        rumor.ensure_id();
        let v = serde_json::to_value(&rumor).unwrap();
        assert_eq!(
            unsigned_event(&v.to_string()).map(|r| r.pubkey),
            Some(rumor.pubkey)
        );
        let mut no_id = v.clone();
        no_id.as_object_mut().unwrap().remove("id");
        assert!(unsigned_event(&no_id.to_string()).is_some());
        for field in ["id", "pubkey"] {
            for bad in bad_forms(v[field].as_str().unwrap()) {
                let mut w = v.clone();
                w[field] = bad.clone().into();
                assert!(
                    unsigned_event(&w.to_string()).is_none(),
                    "{field} = {bad:?}"
                );
            }
        }
    }
}
