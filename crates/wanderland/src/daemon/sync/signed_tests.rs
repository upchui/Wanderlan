//! The signatures that come with a network: from whom a site takes them over.
//! The daemons of the boxes, each with its files (see `lost_tests`).

use wanderlan_core::signed::{Record, Unit};
use wanderlan_core::xeddsa::RANDOM_LEN;

use super::lost_tests::{Daemon, TestBox, boxes};
use super::*;

/// The server s, its client c and x, a client of c: each daemon started
/// with its view.
fn chain(test: &str) -> ([TestBox; 3], [Daemon; 3]) {
    let (s, c, network) = boxes(test);
    let x = TestBox::new(test, "x");
    let network = format!(
        "{network}\n[site.x]\nid = \"{}\"\naddress = \"192.0.2.9\"\nserver = \"{}\"\n",
        x.id, c.id
    );
    let server = s.first(&network);
    let middle = c.first(&server.view_of(c.id));
    let below = x.first(&middle.view_of(x.id));
    ([s, c, x], [server, middle, below])
}

/// The tombstone of a site that is not there, signed by a key that no site
/// has, for `network` (at its revision).
fn made_up_tombstone(network: &Network) -> (Unit, String) {
    let stranger = Identity::from_secret([8; 32]);
    let unit = Unit::Site(Identity::from_secret([6; 32]).id());
    let record = Record::sign(&stranger, unit, network.revision, network, &[1; RANDOM_LEN]);
    (unit, format!("# wanderlan: {}\n", record.line()))
}

/// A client takes a part that is not its own on trust only from its uplink:
/// not from a client below it that sends the network it has.
#[tokio::test]
async fn a_client_takes_records_on_trust_only_from_its_uplink() {
    let ([s, c, x], [server, mut middle, mut below]) = chain("trust");
    let (unit, line) = made_up_tombstone(&middle.network());
    let text = format!("{line}{}", below.sends(c.id));
    let answer = middle.ctl.pushed_to_us(x.id, text).await;
    assert_eq!(answer, sync_net::PushAnswer::Ok, "{}", middle.said());
    assert!(middle.ctl.signing.records.get(&unit).is_none());
    // The same from its uplink: its word.
    let text = format!("{line}{}", server.view_of(c.id));
    middle.ctl.fetched(s.id, FetchMode::Replace, Ok(text)).await;
    assert!(
        middle.ctl.signing.records.get(&unit).is_some(),
        "{}",
        middle.said()
    );
}
