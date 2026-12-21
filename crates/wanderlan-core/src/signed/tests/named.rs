//! Signatures with the name of the network: a record of another network is
//! none of this one, and sites of versions that know no names go on.

use super::*;

/// The versions before the names, as far as they read what this one
/// writes: the line of a record and the check of its signature, as they
/// were (but for the names of the things).
mod older {
    use super::super::super::{HEADER, Unit, content};
    use crate::config::Network;
    use crate::identity::{SiteId, base64_decode, base64_encode};
    use crate::xeddsa::{SIGNATURE_LEN, Signature};

    const WORD: &str = "sig ";
    const PROOF: &str = "proof ";
    const LABEL: &[u8] = b"wanderlan signed unit v1";

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct Record {
        pub(super) unit: Unit,
        pub(super) seq: u64,
        pub(super) signer: SiteId,
        pub(super) signature: Signature,
        pub(super) proof: Option<Signature>,
    }

    fn message(unit: &Unit, seq: u64, content: Option<&str>) -> Vec<u8> {
        let text = unit.to_string();
        let mut m = Vec::with_capacity(LABEL.len() + text.len() + 64);
        m.extend_from_slice(LABEL);
        m.push(0);
        m.extend_from_slice(text.as_bytes());
        m.push(0);
        m.extend_from_slice(&seq.to_be_bytes());
        match content {
            Some(c) => {
                m.push(1);
                m.extend_from_slice(c.as_bytes());
            }
            None => m.push(0),
        }
        m
    }

    impl Record {
        pub(super) fn consented(&self) -> bool {
            let Unit::Identity(from, to) = self.unit else {
                return true;
            };
            to.is_provisional()
                || self.signer == to
                || self.signer == from
                || self.proof.is_some_and(|p| {
                    to.verify(&[&super::super::super::takeover_message(from, to)], &p)
                })
        }

        pub(super) fn verifies(&self, network: &Network) -> bool {
            let m = message(
                &self.unit,
                self.seq,
                content(network, &self.unit).as_deref(),
            );
            self.signer.verify(&[&m], &self.signature)
        }

        pub(super) fn line(&self) -> String {
            let proof = self
                .proof
                .map(|p| format!(" {PROOF}{}", base64_encode(&p)))
                .unwrap_or_default();
            format!(
                "{WORD}{} {} {} {}{proof}",
                self.seq,
                self.signer,
                base64_encode(&self.signature),
                self.unit
            )
        }

        pub(super) fn parse_line(line: &str) -> Option<Self> {
            let rest = line
                .strip_prefix(HEADER)
                .or_else(|| line.strip_prefix(WORD))?;
            let mut words = rest.splitn(4, ' ');
            let seq = words.next()?.parse::<u64>().ok()?;
            let signer = words.next()?.parse::<SiteId>().ok()?;
            let signature = base64_decode::<SIGNATURE_LEN>(words.next()?)?;
            let rest = words.next()?;
            let (unit, proof) = match rest.split_once(&format!(" {PROOF}")) {
                Some((unit, proof)) => (unit, Some(base64_decode::<SIGNATURE_LEN>(proof)?)),
                None => (rest, None),
            };
            let unit = Unit::parse(unit)?;
            Some(Self {
                unit,
                seq,
                signer,
                signature,
                proof,
            })
        }

        /// Whether a site of these versions takes it in place of `other`
        /// (both valid).
        pub(super) fn taken_for(&self, other: &Self) -> bool {
            self != other && (self.seq, self.signature) > (other.seq, other.signature)
        }
    }
}

/// The name the server `n` gives the network; `which` tells networks apart.
fn name(n: u8, which: u8) -> Name {
    Name {
        server: id(n),
        random: [which; names::NAME_LEN],
    }
}

/// The names of the network of these tests: those of its servers.
fn names() -> Names {
    let mut names = Names::default();
    for n in [1, 2, 4] {
        names.add(name(n, 1));
    }
    names
}

/// Signed by `by` with the name of its server in this network (c is a
/// client of a).
fn named(network: &Network, unit: Unit, seq: u64, by: u8) -> Record {
    let server = if by == 3 { 1 } else { by };
    let mut record = sign(network, unit, seq, by);
    record.name(&key(by), &name(server, 1), network, &RANDOM);
    record
}

/// `network()` with other ports at c: what c changed and signed, in this
/// network or in another one.
fn with_ports() -> Network {
    let mut new = network();
    new.revision = 11;
    new.site_mut(id(3)).unwrap().ports.control = Some(52000);
    new
}

/// What `check` says of `with_ports` with `record`, at b (a server), where
/// only signatures with one of `names` count, or all.
fn problems(record: &Record, names: Option<&Names>) -> Vec<String> {
    let (old, new) = (network(), with_ports());
    let stored = signed(&old, 10);
    let mut received = stored.clone();
    received.insert(record.clone());
    let found = check(&Change {
        names,
        ..change(&old, &new, &received, &stored, 2)
    });
    assert_eq!(
        found.problems.is_empty(),
        found.signed.contains(&record.unit)
    );
    assert_eq!(
        found.unnamed,
        if found.problems.is_empty() || names.is_none() {
            BTreeSet::new()
        } else {
            [id(1)].into()
        }
    );
    found.problems
}

const REFUSED: &str = "the ports of site \"c\" is signed by \"c\" without the name of this network (by an older version of wanderlan, which has to be updated there, or for another network)";

/// c has rights in two networks with one key, with the same unit and the
/// same content there: what it signed in the other one is replayed here.
#[test]
fn a_record_of_another_network_is_refused() {
    let new = with_ports();
    let unit = Unit::Ports(id(3));
    // In the other network its server a (or another one) gives it another
    // name.
    let mut other = sign(&new, unit, 11, 3);
    other.name(&key(3), &name(1, 2), &new, &RANDOM);
    assert!(other.verifies(&new), "unit, number and content fit");
    assert_eq!(problems(&other, Some(&names())), [REFUSED]);
    let mut elsewhere = sign(&new, unit, 11, 3);
    elsewhere.name(&key(3), &name(8, 1), &new, &RANDOM);
    assert_eq!(problems(&elsewhere, Some(&names())), [REFUSED]);
    // Made to look like one of an older version, or with something else in
    // the place of the name: the name of this network, over another unit.
    let mut stripped = other.clone();
    stripped.proof = None;
    assert_eq!(problems(&stripped, Some(&names())), [REFUSED]);
    let mut copied = other.clone();
    copied.proof = named(&new, Unit::Name(id(3)), 11, 3).proof;
    assert_eq!(problems(&copied, Some(&names())), [REFUSED]);
    // What c signed in this network is taken, with the name of any of its
    // servers (c was a client of d when it signed).
    assert!(problems(&named(&new, unit, 11, 3), Some(&names())).is_empty());
    let mut moved = sign(&new, unit, 11, 3);
    moved.name(&key(3), &name(4, 1), &new, &RANDOM);
    assert!(problems(&moved, Some(&names())).is_empty());
    // Before that counts (and in the versions before): all of them.
    for record in [&other, &elsewhere, &stripped, &copied] {
        assert!(problems(record, None).is_empty());
    }
}

/// Until the names count, and where the server of the signer gives none
/// (an older version, or never reached), a signature of an older version
/// is as good as ever.
#[test]
fn a_site_of_an_older_version_is_taken_until_the_names_count() {
    let new = with_ports();
    let record = sign(&new, Unit::Ports(id(3)), 11, 3);
    assert!(problems(&record, None).is_empty());
    assert_eq!(problems(&record, Some(&names())), [REFUSED]);
    // a, the server of c, runs an older version; so do all.
    let mut some = Names::default();
    some.add(name(2, 1));
    some.add(name(4, 1));
    assert!(problems(&record, Some(&some)).is_empty());
    assert!(problems(&record, Some(&Names::default())).is_empty());
    // It went back to one after it gave its name.
    let mut back = names();
    assert!(back.learn_from_server(id(2), id(1), "[network]\nrevision = 3\n"));
    assert!(problems(&record, Some(&back)).is_empty());
    // Once c runs this version, it signs what it signed with the name too:
    // the same record, taken where it was refused.
    let mut records = signed(&network(), 10);
    records.insert(record.clone());
    let mut n = 0;
    let mut random = || {
        n += 1;
        Some([n; RANDOM_LEN])
    };
    assert!(records.name(&key(3), &name(1, 1), &new, &mut random));
    let now = records.get(&record.unit).unwrap();
    assert!(now.same(&record) && now.verifies(&new));
    assert!(problems(now, Some(&names())).is_empty());
    // All its own (its name too), those of no other site; once.
    let count = |by: u8| {
        let all: Vec<&Record> = records.iter().filter(|r| r.signer == id(by)).collect();
        let done = all.iter().filter(|r| r.named(&new, &names())).count();
        (all.len(), done)
    };
    assert_eq!(count(3), (2, 2));
    assert_eq!(count(2), (2, 0));
    assert!(!records.name(&key(3), &name(1, 1), &new, &mut random));
}

/// What was signed before the names count stays so: a site that was off
/// meanwhile refuses only what it would have to take over anew.
#[test]
fn what_a_site_has_stays_signed() {
    let names = names();
    let old = network();
    let stored = signed(&old, 10);
    assert!(stored.missing(&old, id(2)).is_empty());
    // A network with a change of a, every other part signed by older
    // versions as before.
    let mut new = old.clone();
    new.revision = 40;
    new.rename_site(id(1), "a2");
    let mut received = stored.clone();
    received.insert(named(&new, Unit::Name(id(1)), 40, 1));
    let of = |stored: &Records, received: &Records, me: u8| {
        check(&Change {
            names: Some(&names),
            ..change(&old, &new, received, stored, me)
        })
        .problems
    };
    assert_eq!(of(&stored, &received, 2), Vec::<String>::new());
    // Signed by a without the name, where b took it before (its files went
    // back): it knows the record.
    received.insert(sign(&new, Unit::Name(id(1)), 40, 1));
    assert_eq!(of(&stored, &received, 2).len(), 1);
    let mut had = stored.clone();
    had.insert(sign(&new, Unit::Name(id(1)), 40, 1));
    assert_eq!(of(&had, &received, 2), Vec::<String>::new());
    assert_eq!(of(&had, &had, 2), Vec::<String>::new());
}

/// Its uplink refuses a change of a client: the state before it comes
/// back, also where that was signed by an older version. Not an older state
/// of a part it did not change.
#[test]
fn a_client_takes_its_state_back_without_the_name() {
    let full = network();
    let view = crate::view::view_for(&full, id(3));
    let stored = signed(&full, 10).for_view(&view, id(3));
    let mut renamed = view.clone();
    renamed.revision = 11;
    renamed.rename_site(id(3), "c2");
    let mut mine = stored.clone();
    mine.insert(named(&renamed, Unit::Name(id(3)), 11, 3));
    let mut back = view.clone();
    back.revision = 12;
    let changed: BTreeMap<Unit, u64> = [(Unit::Name(id(3)), 10)].into();
    let mut names = Names::default();
    let text = names_text(&[name(1, 1)]);
    names.learn_from_uplink(id(1), &text);
    let refused = Change {
        takeback: Takeback::All,
        changed: &changed,
        names: Some(&names),
        ..change(&renamed, &back, &stored, &mine, 3)
    };
    assert_eq!(check(&refused).problems, Vec::<String>::new());
    let replayed = Change {
        changed: &NO_CHANGES,
        ..refused
    };
    assert_eq!(check(&replayed).problems.len(), 1);
    // What is none of its own: its uplink's word, as ever, whoever signed.
    let mut vlans = full.clone();
    vlans.revision = 13;
    vlans.vlans = VlanSet::from_range(10, 30);
    let now = crate::view::view_for(&vlans, id(3));
    let problems = |new: &Network, received: &Records, names: &Names| {
        check(&Change {
            names: Some(names),
            ..change(&view, new, received, &stored, 3)
        })
        .problems
        .len()
    };
    for by in [1, 2] {
        let mut received = stored.clone();
        received.insert(sign(&now, Unit::Network, 13, by));
        assert_eq!(problems(&now, &received, &names), 0);
    }
    // A part of its own not: its uplink gave a name. One of an older version
    // gives none.
    let mut offline = view.clone();
    offline.revision = 13;
    offline.site_mut(id(3)).unwrap().online = false;
    let mut received = stored.clone();
    received.insert(sign(&offline, Unit::Tunnel(id(3)), 13, 1));
    assert_eq!(problems(&offline, &received, &names), 1);
    let mut older = names.clone();
    older.learn_from_uplink(id(1), "[network]\n");
    assert_eq!(problems(&offline, &received, &older), 0);
    received.insert(named(&offline, Unit::Tunnel(id(3)), 13, 1));
    assert_eq!(problems(&offline, &received, &names), 0);
    // Made a server, it takes the parts it did not see as they are.
    let mut server = full.clone();
    server.revision = 14;
    server.site_mut(id(3)).unwrap().uplink = None;
    let mut received = stored.clone();
    for r in signed(&full, 10).iter() {
        received.insert(r.clone());
    }
    received.insert(named(&server, Unit::Site(id(3)), 14, 1));
    received.insert(named(&server, Unit::Tunnel(id(3)), 14, 1));
    assert_eq!(problems(&server, &received, &names), 0);
    received.insert(sign(&server, Unit::Site(id(3)), 14, 1));
    assert_eq!(problems(&server, &received, &names), 1);
}

/// A change of the network that a client below passes on is no word of the
/// uplink: its signature counts only with the name of the network.
#[test]
fn a_change_a_client_passes_on_carries_the_name() {
    // x (5), a client of c, which changes itself.
    let mut full = network();
    full.site_mut(id(3)).unwrap().changes = Changes::Both;
    full.sites.push(Site {
        id: id(5),
        uplink: Some(id(3)),
        ..Site::new("x", Ipv4Addr::new(10, 0, 0, 5))
    });
    let view = crate::view::view_for(&full, id(3));
    let stored = signed(&full, 10).for_view(&view, id(3));
    let mut names = Names::default();
    names.learn_from_uplink(id(1), &names_text(&[name(1, 1)]));
    let mut vlans = view.clone();
    vlans.revision = 11;
    vlans.vlans = VlanSet::from_range(10, 30);
    let mut plain = stored.clone();
    let mut record = sign(&vlans, Unit::Network, 11, 5);
    plain.insert(record.clone());
    let passed_on = Change {
        relayed: true,
        names: Some(&names),
        ..change(&view, &vlans, &plain, &stored, 3)
    };
    let found = check(&passed_on);
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    assert!(found.unnamed.contains(&id(1)));
    let mut named = stored.clone();
    record.name(&key(5), &name(1, 1), &vlans, &RANDOM);
    named.insert(record);
    let found = check(&Change {
        received: &named,
        ..passed_on
    });
    assert!(found.problems.is_empty(), "{:?}", found.problems);
}

/// Sites of the versions before read, check, keep and pass on a record with
/// the name as any other, and it comes back as it was.
#[test]
fn older_versions_take_and_pass_on_signatures_with_the_name() {
    let mut network = network();
    let units = units(&network);
    for unit in units {
        let record = named(&network, unit, 10, 1);
        for line in [record.line(), format!("# wanderlan: {}", record.line())] {
            let read = older::Record::parse_line(&line).unwrap();
            assert!(read.verifies(&network) && read.consented(), "{unit}");
            assert_eq!(read.line(), record.line());
            assert_eq!(Record::parse_line(&read.line()), Some(record.clone()));
        }
        // Made anew with the name, it changes nothing there.
        let plain = older::Record::parse_line(&sign(&network, unit, 10, 1).line()).unwrap();
        let read = older::Record::parse_line(&record.line()).unwrap();
        assert!(!read.taken_for(&plain) && !plain.taken_for(&read));
        assert_eq!(read.signature, plain.signature);
    }
    // An identity change its old or its new key signed needs no consent: its
    // place holds the name. With the consent it stays as it is.
    network.rekey(id(3), id(9));
    let unit = Unit::Identity(id(3), id(9));
    for by in [3, 9] {
        let mut record = sign(&network, unit, 11, by);
        record.name(&key(by), &name(1, 1), &network, &RANDOM);
        let read = older::Record::parse_line(&record.line()).unwrap();
        assert!(read.verifies(&network) && read.consented());
    }
    let mut record = sign(&network, unit, 11, 1);
    record.proof = Some(key(9).sign(&[&takeover_message(id(3), id(9))], &RANDOM));
    let mut records = Records::default();
    records.insert(record.clone());
    assert!(!records.name(&key(1), &name(1, 1), &network, || Some(RANDOM)));
    assert_eq!(records.get(&unit), Some(&record));
    assert!(
        older::Record::parse_line(&record.line())
            .unwrap()
            .consented()
    );
    // The names are lines of the header that they leave out.
    let text = format!(
        "{}{}",
        names().header(None),
        records.render("# wanderlan: ")
    );
    let read: Vec<older::Record> = text.lines().filter_map(older::Record::parse_line).collect();
    assert_eq!(read.len(), 1);
}

/// The same signature with the name of the network wins over the one
/// without, whichever comes first: an older version keeps the one it has.
#[test]
fn the_signature_with_the_name_spreads() {
    let mut network = network();
    network.revision = 10;
    let may = |r: &Record| policy::authorized(&network, &network, &r.unit, r.signer);
    let unit = Unit::Ports(id(3));
    let plain = sign(&network, unit, 10, 3);
    let full = named(&network, unit, 10, 3);
    let mut wrong = plain.clone();
    wrong.name(&key(3), &name(8, 9), &network, &RANDOM);
    let mut junk = plain.clone();
    junk.proof = Some([7; SIGNATURE_LEN]);
    let records = |r: &Record| {
        let mut out = Records::default();
        out.insert(r.clone());
        out
    };
    let known = names();
    let takes = |have: &Record, got: &Record, names: &Names| {
        let mut records_here = records(have);
        let changed = records_here.take(&records(got), &network, names, 10, may);
        assert_eq!(changed, records_here.get(&unit) != Some(have));
        changed
    };
    assert!(full.same(&plain));
    assert!(takes(&plain, &full, &known));
    assert!(!takes(&full, &plain, &known));
    assert!(!takes(&full, &full, &known));
    // One this site does not know (yet) is passed on, but takes the place of
    // none it knows.
    assert!(takes(&plain, &full, &Names::default()));
    assert!(takes(&wrong, &full, &known) && takes(&junk, &full, &known));
    assert!(!takes(&full, &wrong, &known) && !takes(&full, &junk, &known));
    assert!(!takes(&full, &junk, &Names::default()));
    // Also where its signer could sign the part then, not now (the entry of
    // a box that joined again, say), but only to the same signature.
    let mut here = records(&plain);
    assert!(!here.take(
        &records(&sign(&network, unit, 10, 2)),
        &network,
        &known,
        10,
        |_| false
    ));
    assert!(here.take(&records(&full), &network, &known, 10, |_| false));
    assert_eq!(here, records(&full));
    // A site tells by it that a peer lacks it.
    assert!(records(&full).name_more_than(&records(&plain)));
    assert!(!records(&plain).name_more_than(&records(&full)));
    assert!(!records(&full).name_more_than(&records(&junk)));
    assert!(!records(&full).name_more_than(&Records::default()));
}

/// A box that joins again: its consent has the place of the name in the
/// record of its identity. The ports of the site, signed with it, tell the
/// network.
#[test]
fn an_identity_change_with_consent_is_of_this_network() {
    let old = network();
    let stored = signed(&old, 10);
    let mut new = old.clone();
    new.revision = 11;
    new.rekey(id(3), id(9));
    let mut consented = sign(&new, Unit::Identity(id(3), id(9)), 11, 1);
    consented.proof = Some(key(9).sign(&[&takeover_message(id(3), id(9))], &RANDOM));
    let names = names();
    let of = |received: &Records, names: Option<&Names>| {
        let found = check(&Change {
            names,
            ..change(&old, &new, received, &stored, 4)
        });
        assert_eq!(found.problems.is_empty(), found.doubtful.is_empty());
        found.problems
    };
    // From another network, with all it signed there.
    let mut received = stored.clone();
    received.insert(consented);
    for unit in carried(&new, id(9)) {
        received.insert(sign(&new, unit, 11, 1));
    }
    let problem = "the other identity of site \"c\" is signed by \"a\" without the name of this network (by an older version of wanderlan, which has to be updated there, or for another network)";
    assert_eq!(of(&received, Some(&names)), [problem]);
    assert!(of(&received, None).is_empty());
    // In this one: a signed the ports of the site anew with it, or the new
    // key signs them since.
    for by in [1, 9] {
        let mut received = received.clone();
        received.insert(sign(&new, Unit::Ports(id(9)), 11, by));
        assert_eq!(of(&received, Some(&names)).len(), 1);
        let mut ports = sign(&new, Unit::Ports(id(9)), 11, by);
        ports.name(&key(by), &name(1, 1), &new, &RANDOM);
        received.insert(ports);
        assert_eq!(of(&received, Some(&names)), Vec::<String>::new());
    }
    // Not b, which may not.
    let mut ports = sign(&new, Unit::Ports(id(9)), 11, 2);
    ports.name(&key(2), &name(2, 1), &new, &RANDOM);
    received.insert(ports);
    assert_eq!(of(&received, Some(&names)).len(), 1);
    // The old key signs its own change, with the name in the record.
    let mut received = stored.clone();
    received.insert(sign(&new, Unit::Identity(id(3), id(9)), 11, 3));
    assert_eq!(of(&received, Some(&names)).len(), 1);
    received.insert(named(&new, Unit::Identity(id(3), id(9)), 11, 3));
    assert_eq!(of(&received, Some(&names)), Vec::<String>::new());
}

/// A network text with the header lines of `names`.
fn names_text(names: &[Name]) -> String {
    let mut text = String::from("# wanderlan: base x\n");
    for n in names {
        text.push_str(&Names::from(*n).header(None));
    }
    text + "[network]\nrevision = 3\n"
}

/// A server's name counts only from itself, the uplink's word for all.
#[test]
fn a_name_counts_from_the_server_that_gives_it() {
    let given: Vec<Name> = vec![name(1, 1), name(2, 5), name(4, 1)];
    let text = names_text(&given);
    // a, a server, also tells names of b and d: none of them counts.
    let mut at_b = Names::default();
    at_b.add(name(2, 1));
    assert!(at_b.learn_from_server(id(2), id(1), &text));
    assert!(!at_b.learn_from_server(id(2), id(1), &text), "known");
    assert!(at_b.of_server(id(1)) && !at_b.of_server(id(4)));
    assert_eq!(at_b.iter().count(), 2);
    assert_eq!(at_b.own(id(2), None), Some(name(2, 1)), "its own stays");
    // a made another one: the newest first, the one before is known still.
    let anew = names_text(&[name(1, 2)]);
    assert!(
        at_b.learn_from_server(id(2), id(1), &anew) && !at_b.learn_from_server(id(2), id(1), &anew)
    );
    assert_eq!(at_b.own(id(1), None), Some(name(1, 2)));
    assert_eq!(at_b.iter().count(), 3);
    // Other servers between do not make it new.
    assert!(at_b.learn_from_server(id(2), id(4), &names_text(&[name(4, 1)])));
    assert!(!at_b.learn_from_server(id(2), id(1), &anew));
    // c, a client of a: all of them, the first is the one to sign with, and
    // it passes them on to its clients in that order.
    let mut at_c = Names::default();
    assert!(at_c.learn_from_uplink(id(1), &text) && !at_c.learn_from_uplink(id(1), &text));
    let own = at_c.own(id(3), Some(id(1)));
    assert_eq!(own, Some(name(1, 1)));
    assert!(at_c.of_uplink(id(1)) && !at_c.of_uplink(id(2)));
    let mut below = Names::default();
    below.learn_from_uplink(id(3), &at_c.header(own.as_ref()));
    assert_eq!(below.iter().copied().collect::<Vec<_>>(), given);
    // It becomes a client of b: b's first, the others are known still.
    assert!(at_c.learn_from_uplink(id(2), &names_text(&[name(2, 1)])));
    assert_eq!(at_c.own(id(3), Some(id(2))), Some(name(2, 1)));
    assert!(at_c.of_uplink(id(2)) && !at_c.of_uplink(id(1)));
    assert_eq!(at_c.iter().count(), 4);
    // Made a server it has none of its own yet.
    assert_eq!(at_c.own(id(3), None), None);
    // It gives itself one, and no uplink gave the first any more: a client
    // of b again, it asks b which to sign with.
    at_c.no_uplink();
    at_c.add(name(3, 1));
    assert!(!at_c.of_uplink(id(2)));
    assert!(at_c.learn_from_uplink(id(2), &names_text(&[name(2, 1)])));
    assert_eq!(at_c.own(id(3), Some(id(2))), Some(name(2, 1)));
    // The file holds them, and nothing a text or a file has else is one.
    for names in [&at_b, &at_c, &below, &Names::default()] {
        assert_eq!(Names::parse(&names.render()), *names);
    }
    let mut none = Names::default();
    let toml = "name = \"x\"\nuplink = \"y\"\n# wanderlan: name x y\n# wanderlan: name\n";
    assert!(!none.learn_from_uplink(id(1), toml));
    let provisional = Name {
        server: SiteId::provisional("a"),
        random: [1; names::NAME_LEN],
    };
    assert!(!none.learn_from_uplink(id(1), &names_text(&[provisional])));
}

/// The names kept stay few, however many a peer tells; its own names push
/// out no other server's.
#[test]
fn the_names_kept_are_bounded() {
    let mut names = names();
    for which in 10..200 {
        names.learn_from_server(id(2), id(1), &names_text(&[name(1, which)]));
    }
    assert!(names.of_server(id(2)) && names.of_server(id(4)));
    assert_eq!(names.iter().filter(|n| n.server == id(1)).count(), 4);
    assert_eq!(names.own(id(1), None), Some(name(1, 199)));
    let many: Vec<Name> = (0..200).map(|n| name(5, n)).collect();
    names.learn_from_server(id(2), id(5), &names_text(&many));
    assert_eq!(names.own(id(5), None), Some(name(5, 0)));
    assert_eq!(names.iter().count(), 10);
}

/// A box whose files were replaced by hand is in another network with the
/// same key: it keeps no name of the one before.
#[test]
fn another_network_with_the_same_key_is_told() {
    let here = network();
    let had = signed(&here, 10);
    // The same network, however it changed: sites gone, added, with another
    // identity.
    let mut now = here.clone();
    now.sites.retain(|s| [id(1), id(3)].contains(&s.id));
    assert!(!another_network(&[&had], &now, id(1)));
    now.rekey(id(3), id(9));
    assert!(another_network(&[&had], &now, id(1)));
    let mut rekeyed = had.clone();
    rekeyed.insert(sign(&now, Unit::Identity(id(3), id(9)), 11, 1));
    assert!(!another_network(&[&rekeyed], &now, id(1)));
    // Another one: only this site is of both, or nothing.
    let mut other = here.clone();
    other.sites.retain(|s| s.id == id(1));
    assert!(another_network(&[&had], &other, id(1)));
    other.sites.push(Site {
        id: id(7),
        ..Site::new("x", Ipv4Addr::new(10, 0, 0, 7))
    });
    assert!(another_network(&[&had], &other, id(1)));
    // Its first one, or one it was alone in.
    assert!(!another_network(&[&Records::default()], &here, id(1)));
    let mut alone = Records::default();
    alone.insert(sign(&here, Unit::Name(id(1)), 10, 1));
    assert!(!another_network(&[&alone], &here, id(1)));
}

/// The names of `count` servers other than those of these tests, one each.
fn many_servers(count: u16) -> Vec<Name> {
    (0..count)
        .map(|n| {
            let [hi, lo] = n.to_be_bytes();
            // (Not the first byte: the key leaves out its lowest bits.)
            let mut secret = [200; 32];
            secret[1..3].copy_from_slice(&[hi, lo]);
            Name {
                server: Identity::from_secret(secret).id(),
                random: [lo; names::NAME_LEN],
            }
        })
        .collect()
}

/// A server (a) learns the names of `others`, the other servers, as the
/// sync fetches their texts.
fn learned_by_a(others: &[Name]) -> Names {
    let mut names = Names::from(name(1, 1));
    for n in others {
        assert!(names.learn_from_server(id(1), n.server, &names_text(&[*n])));
    }
    names
}

/// A server keeps the name it gave the network however many servers the
/// network has: it is the oldest it knows, but no other pushes it out.
#[test]
fn a_server_keeps_its_own_name_however_many_servers_the_network_has() {
    let names = learned_by_a(&many_servers(64));
    assert_eq!(names.own(id(1), None), Some(name(1, 1)));
    assert_eq!(names.iter().count(), 65);
    // Past the most sites a network has, the servers that gave theirs
    // longest ago go, never this one.
    let others = many_servers(crate::config::MAX_SITES as u16 + 10);
    let names = learned_by_a(&others);
    assert_eq!(names.own(id(1), None), Some(name(1, 1)));
    assert!(others[10..].iter().all(|n| names.of_server(n.server)));
    assert!(!others[..10].iter().any(|n| names.of_server(n.server)));
}

/// Every server of a network with many is known: also the one whose name
/// came first.
#[test]
fn the_names_of_many_servers_are_all_known() {
    let others = many_servers(100);
    let names = learned_by_a(&others);
    assert!(others.iter().all(|n| names.of_server(n.server)));
    // The file holds them all.
    assert_eq!(Names::parse(&names.render()), names);
    // So does a client of a, which signs with the name of a.
    let own = names.own(id(1), None);
    let mut at_c = Names::default();
    assert!(at_c.learn_from_uplink(id(1), &names.header(own.as_ref())));
    assert_eq!(at_c.own(id(3), Some(id(1))), Some(name(1, 1)));
    assert!(others.iter().all(|n| at_c.of_server(n.server)));
}

/// With many servers the names settle: asked again, a server tells what
/// is known, and nothing changes.
#[test]
fn the_names_of_many_servers_settle() {
    let others = many_servers(100);
    let mut names = learned_by_a(&others);
    let before = names.clone();
    for n in &others {
        assert!(!names.learn_from_server(id(1), n.server, &names_text(&[*n])));
    }
    assert_eq!(names, before);
}
