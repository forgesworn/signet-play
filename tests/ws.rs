//! The live websocket relay client, against a loopback websocket server that
//! fronts the in-memory relay (no internet). The relay client's own websocket
//! tests live in the `fray-relay-client` crate.

mod support;

use std::sync::Arc;
use std::time::Duration;

use decented_signet::relay::{Connector, FakeNetwork, RelayMsg, SubStatus, WsConnector};
use decented_signet::signin::RelayFailure;
use decented_signet::{SignInEvent, Signet};
use nostr::prelude::{Filter, Keys, Kind};
use support::*;

const T: Duration = Duration::from_secs(10);

#[test]
fn full_sign_in_over_websockets() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let net = FakeNetwork::new();
    let url = serve_ws(net.clone(), &rt).url;
    let persona = Keys::generate();
    let signer = FakeMySignet::new(&net, persona.clone());
    let dir = temp_dir("ws");
    let mut cfg = config(&dir);
    cfg.relays = vec![url];
    let s = Signet::with_connector(cfg, Keys::generate(), Arc::new(WsConnector));
    let si = s.sign_in();
    // AwaitingApproval comes only once the relay carries our subscription.
    assert_eq!(
        wait_for(T, "listening", || si.poll()),
        SignInEvent::AwaitingApproval
    );
    assert!(net.hub(RELAY).open_subscriptions() > 1);
    signer.open_app_link(si.app_link());
    let events = drain_sign_in(&si, T);
    assert!(
        matches!(events.last(), Some(SignInEvent::Attested { .. })),
        "{events:?}"
    );
    assert_eq!(s.persona(), Some(persona.public_key()));
    let _ = std::fs::remove_dir_all(dir);
}

/// A relay that answers the websocket upgrade with HTTP 503 (damus, on the
/// day): the subscription's status says so, and the failure reads as
/// "unavailable (503)".
#[test]
#[allow(clippy::result_large_err)]
fn a_503_on_the_upgrade_is_reported_as_the_reason() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    rt.spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = tokio_tungstenite::accept_hdr_async(tcp, |_req: &_, _resp| {
                    Err(tokio_tungstenite::tungstenite::http::Response::builder()
                        .status(503)
                        .body(None)
                        .unwrap())
                })
                .await;
            });
        }
    });
    let set = WsConnector.connect(std::slice::from_ref(&url));
    let mut sub = set.subscribe(vec![Filter::new().kind(Kind::GiftWrap)]);
    assert!(matches!(
        wait_for(T, "eose", || sub.try_recv()),
        RelayMsg::Eose
    ));
    let SubStatus::Down(reason) = sub.status() else {
        panic!("{:?}", sub.status())
    };
    assert_eq!(
        RelayFailure::from_down(&reason),
        RelayFailure::Http(503),
        "{reason}"
    );
    assert_eq!(RelayFailure::Http(503).phrase(), "unavailable (503)");
}
