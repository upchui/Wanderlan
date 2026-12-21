//! The tests of the table of the compression that need no kernel (those
//! with one: [`crate::sys::compress`]).

use std::time::{Duration, Instant};

use super::*;

fn conv(n: u8) -> Conv {
    Conv {
        vni: 0x00ab_cd00 | u32::from(n),
        dst: [2, 0x11, 0x22, 0x33, 0x44, n],
        src: [2, 0x66, 0x77, 0x88, 0x99, 0xaa],
        tci: n.is_multiple_of(2).then_some(0xe000 | u16::from(n)),
    }
}

/// The key and the entry as the programs read and write them.
#[test]
fn keys_and_entries_have_the_programs_layout() {
    for n in [0, 1, 200] {
        let key = Key {
            slot: 77,
            conv: conv(n),
        };
        let b = key.to_bytes();
        assert_eq!(b[..3], conv(n).vni.to_be_bytes()[1..]);
        assert_eq!(b[3], 77);
        assert_eq!(b[4..10], conv(n).dst);
        assert_eq!(b[10..16], conv(n).src);
        match conv(n).tci {
            Some(t) => assert_eq!(b[16..20], [0x81, 0, (t >> 8) as u8, t as u8]),
            None => assert_eq!(b[16..20], [0; 4]),
        }
        assert_eq!(Key::from_bytes(&b), Some(key));
        for generation in [false, true] {
            let e = RxEntry::of(&conv(n), generation, 41);
            assert!(e.whole());
            assert_eq!(e.conv(), Some((conv(n), generation)));
            assert_eq!(RxEntry::from_bytes(&e.to_bytes()), Some(e));
            // A word of another version: not whole, nothing decodes.
            for w in 0..3 {
                let mut torn = e;
                torn.words[w][0] = 42;
                assert!(!torn.whole());
                assert_eq!(torn.conv(), None);
            }
            let mut invalid = e;
            invalid.words[0][1] &= !RX_VALID;
            assert_eq!(invalid.conv(), None);
        }
    }
    let mut odd = Key {
        slot: 1,
        conv: conv(1),
    }
    .to_bytes();
    odd[16] = 0x88;
    assert_eq!(Key::from_bytes(&odd), None, "no program puts it together");
    assert_eq!(Key::from_bytes(&odd[..19]), None);
}

/// A message says what the receiver has and missed; anything else does
/// not decode.
#[test]
fn messages_come_back_as_they_were() {
    let m = Message {
        reset: true,
        epoch: 0x0102_0304_0506_0708,
        seq: 77,
        confirm: (0..48u8).map(|i| (i, i % 3 == 0, conv(i))).collect(),
        missed: (0..64u8).collect(),
    };
    let b = m.encode();
    assert!(b.len() <= crate::mtu::wire::TABLE_MAX);
    assert_eq!(Message::decode(&b), Some(m.clone()));
    let empty = Message {
        reset: false,
        epoch: 1,
        seq: 1,
        confirm: Vec::new(),
        missed: Vec::new(),
    };
    assert_eq!(Message::decode(&empty.encode()), Some(empty));
    assert_eq!(Message::decode(&b[..b.len() - 1]), None, "cut short");
    let mut longer = b.clone();
    longer.push(0);
    assert_eq!(Message::decode(&longer), None, "longer");
    let mut version = b.clone();
    version[0] = 2;
    assert_eq!(Message::decode(&version), None, "another version");
    let mut flags = b.clone();
    flags[17] |= 0x40;
    assert_eq!(Message::decode(&flags), None, "an unknown flag of an entry");
    let mut flags = b.clone();
    flags[1] |= 2;
    assert_eq!(Message::decode(&flags), None, "an unknown flag");
}

fn states(ops: &[Op]) -> Vec<(u32, u8)> {
    ops.iter()
        .filter_map(|o| match o {
            Op::State { handle, state } => Some((*handle, *state)),
            _ => None,
        })
        .collect()
}

fn msg(epoch: u64, seq: u32, confirm: &[(u8, bool, Conv)], missed: &[u8]) -> Message {
    Message {
        reset: false,
        epoch,
        seq,
        confirm: confirm.to_vec(),
        missed: missed.to_vec(),
    }
}

/// A conversation gets an entry after [`WANT_MIN`] packets within
/// [`WANT_WINDOW`], defining; only the exact confirmation of its index,
/// generation and conversation makes it confirmed; a miss, a new epoch of
/// the receiver, its reset make it define again; a message of an epoch
/// before, or not newer than the last, changes nothing.
#[test]
fn an_entry_is_used_only_after_its_exact_confirmation() {
    let now = Instant::now();
    let mut s = Sender::new(3, None);
    assert!(
        s.want(conv(1), 5, now).is_empty(),
        "the peer does not decode"
    );
    s.active = true;
    assert!(s.want(conv(1), 1, now).is_empty());
    assert!(
        s.want(conv(1), 1, now + WANT_WINDOW * 2).is_empty(),
        "the window starts again"
    );
    let ops = s.want(conv(1), WANT_MIN, now + WANT_WINDOW * 2);
    let h = handle(3, 0);
    assert_eq!(
        ops,
        vec![
            Op::State {
                handle: h,
                state: ST_DEFINING
            },
            Op::Insert {
                key: Key {
                    slot: 3,
                    conv: conv(1)
                },
                handle: h
            }
        ]
    );
    assert!(s.want(conv(1), 9, now).is_empty(), "it has one");
    assert_eq!(s.counts(), (0, 1));
    // Not exactly what it defined: nothing.
    let mut tagged = conv(1);
    tagged.tci = Some(5);
    let wrong = [
        (0, true, conv(1)),
        (0, false, conv(2)),
        (0, false, tagged),
        (1, false, conv(1)),
    ];
    assert!(states(&s.message(&msg(7, 1, &wrong, &[]))).is_empty());
    assert_eq!(s.counts(), (0, 1));
    let right = [(0, false, conv(1))];
    assert_eq!(
        states(&s.message(&msg(7, 2, &right, &[]))),
        vec![(h, ST_CONFIRMED)]
    );
    assert_eq!(s.counts(), (1, 0));
    // A miss: defining again; a copy of the message before, or one
    // overtaken, changes nothing.
    assert_eq!(
        states(&s.message(&msg(7, 3, &[], &[0]))),
        vec![(h, ST_DEFINING)]
    );
    assert!(
        states(&s.message(&msg(7, 2, &right, &[]))).is_empty(),
        "old"
    );
    assert!(
        states(&s.message(&msg(7, 3, &right, &[]))).is_empty(),
        "again"
    );
    assert_eq!(
        states(&s.message(&msg(7, 4, &right, &[]))),
        vec![(h, ST_CONFIRMED)]
    );
    // Another epoch (a new table there): every confirmed entry defines
    // again before its confirmation of that epoch counts; the epoch before
    // counts no more.
    assert_eq!(
        states(&s.message(&msg(8, 1, &right, &[]))),
        vec![(h, ST_DEFINING), (h, ST_CONFIRMED)]
    );
    assert!(
        states(&s.message(&msg(7, 9, &[], &[0]))).is_empty(),
        "replaced"
    );
    assert_eq!(
        states(&s.message(&msg(9, 1, &[], &[5]))),
        vec![(h, ST_DEFINING)],
        "a message of a new epoch"
    );
    assert_eq!(
        states(&s.message(&msg(9, 2, &right, &[]))),
        vec![(h, ST_CONFIRMED)]
    );
    let mut reset = msg(9, 3, &[], &[]);
    reset.reset = true;
    assert_eq!(states(&s.message(&reset)), vec![(h, ST_DEFINING)]);
    assert_eq!(
        states(&s.message(&msg(9, 4, &right, &[]))),
        vec![(h, ST_CONFIRMED)]
    );
    // The peer started again: all define again; the first message of its
    // new run (another epoch) confirms, the run before counts no more.
    assert_eq!(states(&s.demote()), vec![(h, ST_DEFINING)]);
    assert_eq!(
        states(&s.message(&msg(10, 1, &right, &[]))),
        vec![(h, ST_CONFIRMED)]
    );
    assert!(states(&s.message(&msg(9, 5, &[], &[0]))).is_empty());
}

/// A peer that says for a while that it does not decode the table (one
/// answer is enough) keeps its table and its epoch: the entries define
/// again, and its next messages of that epoch confirm them.
#[test]
fn a_pause_of_the_peer_keeps_its_epoch() {
    let now = Instant::now();
    let mut s = Sender::new(2, None);
    s.active = true;
    s.want(conv(1), WANT_MIN, now);
    let h = handle(2, 0);
    let right = [(0, false, conv(1))];
    assert_eq!(
        states(&s.message(&msg(7, 1, &right, &[]))),
        vec![(h, ST_CONFIRMED)]
    );
    // It does not decode the table for a moment, then again.
    assert_eq!(states(&s.demote()), vec![(h, ST_DEFINING)]);
    assert!(
        states(&s.message(&msg(7, 1, &right, &[]))).is_empty(),
        "a copy"
    );
    assert_eq!(
        states(&s.message(&msg(7, 2, &right, &[]))),
        vec![(h, ST_CONFIRMED)],
        "the next message of its epoch confirms"
    );
}

/// A new run of the peer that this box sees only after the run's first
/// message (its answer came late): the entries define again, and the next
/// messages of that run's epoch confirm them; a late message of the run
/// before, once the new epoch counted, changes nothing.
#[test]
fn a_new_run_seen_after_its_first_message_keeps_its_epoch() {
    let now = Instant::now();
    let mut s = Sender::new(4, None);
    s.active = true;
    s.want(conv(1), WANT_MIN, now);
    let h = handle(4, 0);
    let right = [(0, false, conv(1))];
    assert_eq!(
        states(&s.message(&msg(7, 1, &right, &[]))),
        vec![(h, ST_CONFIRMED)]
    );
    // The new run's first message, then this box sees the new run.
    assert_eq!(
        states(&s.message(&msg(8, 1, &right, &[]))),
        vec![(h, ST_DEFINING), (h, ST_CONFIRMED)]
    );
    assert_eq!(states(&s.demote()), vec![(h, ST_DEFINING)]);
    assert_eq!(
        states(&s.message(&msg(8, 2, &right, &[]))),
        vec![(h, ST_CONFIRMED)],
        "its epoch still counts"
    );
    assert!(
        states(&s.message(&msg(7, 9, &[], &[0]))).is_empty(),
        "the run before"
    );
}

/// A message of an epoch the receiver replaced long ago (a copy) changes
/// nothing, also after a hundred epochs since: the epoch that counts
/// stays.
#[test]
fn a_message_of_an_epoch_long_replaced_changes_nothing() {
    let now = Instant::now();
    let mut s = Sender::new(1, None);
    s.active = true;
    s.want(conv(1), WANT_MIN, now);
    let h = handle(1, 0);
    let right = [(0, false, conv(1))];
    for epoch in 1..100 {
        s.message(&msg(epoch, 1, &[], &[]));
    }
    assert_eq!(
        states(&s.message(&msg(100, 1, &right, &[]))),
        vec![(h, ST_CONFIRMED)]
    );
    assert!(
        states(&s.message(&msg(1, 2, &[], &[0]))).is_empty(),
        "the first epoch"
    );
    assert_eq!(s.counts(), (1, 0));
    assert_eq!(
        states(&s.message(&msg(100, 2, &[], &[0]))),
        vec![(h, ST_DEFINING)],
        "the epoch that counts"
    );
}

/// An index freed waits [`HOLD`] and comes back with the other generation;
/// a start that is not the first since the boot gives none for [`HOLD`];
/// entries unused go where the table is full, and after a long time
/// anyway.
#[test]
fn indexes_wait_and_change_their_generation() {
    let now = Instant::now();
    let mut s = Sender::new(1, None);
    s.active = true;
    for n in 0..=255u8 {
        assert_eq!(states(&s.want(conv(n), WANT_MIN, now)).len(), 1, "{n}");
    }
    assert_eq!(s.counts(), (0, 256));
    let late = Key {
        slot: 1,
        conv: Conv { vni: 9, ..conv(0) },
    };
    assert!(s.want(late.conv, WANT_MIN, now).is_empty(), "full");
    assert!(s.full > 0);
    // Index 0 used, the rest not: they go after IDLE_SCANS of a full table.
    let mut touched = vec![false; 256];
    touched[0] = true;
    for k in 1..IDLE_SCANS {
        let ops = s.scanned(&touched, now);
        assert!(ops.iter().all(|o| matches!(o, Op::State { .. })), "{k}");
        s.full = 1;
    }
    let ops = s.scanned(&touched, now);
    let deleted = ops
        .iter()
        .filter(|o| matches!(o, Op::Delete { .. }))
        .count();
    assert_eq!(deleted, 255);
    assert_eq!(s.counts(), (0, 1));
    // Freed: not given before HOLD.
    assert!(s.want(late.conv, WANT_MIN, now + HOLD / 2).is_empty());
    let later = now + HOLD + Duration::from_secs(1);
    let ops = s.want(late.conv, WANT_MIN, later);
    assert_eq!(
        states(&ops),
        vec![(handle(1, 1), ST_DEFINING | ST_GEN)],
        "the other generation"
    );
    // Unused for long: goes, also where the table is not full.
    let mut s = Sender::new(2, None);
    s.active = true;
    s.want(conv(1), WANT_MIN, now);
    let none = vec![false; 256];
    for _ in 1..IDLE_SCANS_MAX {
        assert!(
            !s.scanned(&none, now)
                .iter()
                .any(|o| matches!(o, Op::Delete { .. }))
        );
    }
    assert!(
        s.scanned(&none, now)
            .iter()
            .any(|o| matches!(o, Op::Delete { .. }))
    );
    // A start that waits.
    let mut s = Sender::new(4, Some(now));
    s.active = true;
    assert!(s.want(conv(1), WANT_MIN, now + HOLD / 2).is_empty());
    let ops = s.want(conv(1), WANT_MIN, later);
    assert_eq!(
        states(&ops),
        vec![(handle(4, 0), ST_DEFINING | ST_GEN)],
        "after a start each index as if freed then"
    );
    // The peer gone: all freed.
    let ops = s.free_all(later);
    assert_eq!(states(&ops), vec![(handle(4, 0), ST_FREE)]);
    assert_eq!(s.counts(), (0, 0));
}

/// The receiver tells the entries definitions came for since its last look
/// (whole and valid ones only) and the indexes short packets missed, in
/// numbered messages; its first says its table is new.
#[test]
fn the_receiver_confirms_what_it_has() {
    let mut r = Receiver::new(6, 99);
    let mut entries = vec![RxEntry::from_bytes(&[0; 32]).unwrap(); 256];
    let first = r.looked(&entries, 10_000);
    assert_eq!(first.len(), 1);
    assert!(first[0].reset && first[0].confirm.is_empty() && first[0].epoch == 99);
    assert_eq!(first[0].seq, 1);
    assert!(r.looked(&entries, 10_050).is_empty(), "nothing new");
    let mut e = RxEntry::of(&conv(4), true, 3);
    e.dseen = 10_060;
    entries[4] = e;
    let mut torn = RxEntry::of(&conv(5), false, 3);
    torn.words[2][0] = 4;
    torn.dseen = 10_060;
    entries[5] = torn;
    entries[9].missed = 10_070;
    let m = r.looked(&entries, 10_100);
    assert_eq!(m.len(), 1);
    assert!(!m[0].reset);
    assert_eq!(m[0].seq, 2);
    assert_eq!(m[0].confirm, vec![(4, true, conv(4))]);
    assert_eq!(m[0].missed, vec![9]);
    assert!(r.looked(&entries, 10_150).is_empty(), "told once");
    // Many: in several messages.
    for (i, e) in entries.iter_mut().enumerate() {
        *e = RxEntry::of(&conv(u8::try_from(i).unwrap()), false, 1);
        e.dseen = 10_160;
        e.missed = 10_160;
    }
    let m = r.looked(&entries, 10_200);
    assert_eq!(m.len(), 6);
    assert_eq!(m.iter().map(|m| m.confirm.len()).sum::<usize>(), 256);
    assert_eq!(m.iter().map(|m| m.missed.len()).sum::<usize>(), 256);
    assert_eq!(
        m.iter().map(|m| m.seq).collect::<Vec<_>>(),
        [3, 4, 5, 6, 7, 8]
    );
    assert!(
        m.iter()
            .all(|m| m.encode().len() <= crate::mtu::wire::TABLE_MAX)
    );
    // (The time wraps.)
    assert!(after(5, u32::MAX - 5));
    assert!(!after(u32::MAX - 5, 5));
}

/// The switch: on unless it says 0.
#[test]
fn the_switch_turns_the_table_off_with_0_only() {
    assert_eq!(off_of(None), Ok(false));
    assert_eq!(off_of(Some("1")), Ok(false));
    assert_eq!(off_of(Some(" 0")), Ok(true));
    assert!(off_of(Some("off")).is_err());
}

/// A slot per peer of a device, the same again for it; a slot freed waits
/// [`HOLD`] before another peer gets it.
#[test]
fn slots_are_given_per_device_and_peer() {
    let dev = "wlg-test-slots";
    let a = SiteId::from_bytes([0xa1; 32]);
    let b = SiteId::from_bytes([0xb2; 32]);
    let sa = assign(dev, a).unwrap();
    assert_eq!(assign(dev, a), Some(sa));
    let sb = assign(dev, b).unwrap();
    assert_ne!(sa, sb);
    assert_eq!(slot_of(dev, b), Some(sb));
    assert_eq!(release(dev, |p| p == a), vec![sb]);
    assert_eq!(slot_of(dev, b), None);
    let c = SiteId::from_bytes([0xc3; 32]);
    assert_ne!(assign(dev, c), Some(sb), "held");
    release(dev, |_| false);
}
