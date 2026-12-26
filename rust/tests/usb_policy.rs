//! Independently implemented synthetic FCC peer. No native execution or server.
use pcoip_rs::urboip::control::{self, Message, PolicyInbox, Rule, Scope};

// Fixed offsets, independent of production decoder. Fixture IDs are invented,
// unallocated values for offline parsing only, never proposed device identities.
fn table(capacity: usize, allow: &[[u8; 8]], deny: &[[u8; 8]]) -> Vec<u8> {
    assert!(allow.len() <= capacity && deny.len() <= capacity);
    let mut wire = vec![0; 4 + 16 * capacity];
    wire[..4].copy_from_slice(&[0, 0, 0, 0x41]);
    for (index, entry) in allow.iter().enumerate() {
        wire[4 + index * 8..12 + index * 8].copy_from_slice(entry);
    }
    for (index, entry) in deny.iter().enumerate() {
        let start = 4 + (capacity + index) * 8;
        wire[start..start + 8].copy_from_slice(entry);
    }
    wire
}

#[test]
fn big_endian_ids_and_raw_class_bytes_are_preserved_without_permission_claim() {
    let wire = table(
        50,
        &[
            [0, 0, 0, 1, 0x12, 0x34, 0xab, 0xcd],
            [0, 0, 0, 2, 8, 6, 0x50, 0], // MSC transparent SCSI/BOT
            [0, 0, 0, 2, 2, 2, 1, 1],    // CDC-ACM communication
            [0, 0, 0, 2, 0x0a, 0, 0, 2], // CDC data
            [0, 0, 0, 2, 0xff, 0xff, 0xff, 3],
            [0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78], // unused data is discarded
        ],
        &[[0, 0, 0, 2, 2, 6, 0, 1]], // Ethernet class/subclass exclusion
    );
    let Message::TableUpdate(tables) = control::decode(&wire, 50, 200).unwrap() else {
        panic!("expected table");
    };
    assert_eq!(tables.allow().len(), 50);
    assert_eq!(tables.deny().len(), 50);
    assert_eq!(
        tables.allow()[0],
        Rule::VidPid {
            vendor: 0x1234,
            product: 0xabcd
        }
    );
    assert_eq!(
        tables.allow()[1],
        Rule::Class {
            csp: [8, 6, 0x50],
            scope: Scope::ClassSubclassProtocol
        }
    );
    assert_eq!(
        tables.allow()[2],
        Rule::Class {
            csp: [2, 2, 1],
            scope: Scope::ClassSubclass
        }
    );
    assert_eq!(
        tables.allow()[3],
        Rule::Class {
            csp: [0x0a, 0, 0],
            scope: Scope::Class
        }
    );
    assert_eq!(
        tables.allow()[4],
        Rule::Class {
            csp: [0xff; 3],
            scope: Scope::Blanket
        }
    );
    assert_eq!(
        tables.deny()[0],
        Rule::Class {
            csp: [2, 6, 0],
            scope: Scope::ClassSubclass
        }
    );
    assert_eq!(tables.allow()[5], Rule::Unused);
    assert!(!tables.storage_lockout_marker());
}

#[test]
fn fixed_messages_retain_unknown_words_and_require_exact_lengths() {
    let control = [0, 0, 0, 0x40, 0x12, 0x34, 0x56, 0x78];
    assert!(matches!(
        control::decode(&control, 50, 200).unwrap(),
        Message::ClientControl(0x12345678)
    ));
    assert!(matches!(
        control::decode(&[0, 0, 0, 0x42], 50, 200).unwrap(),
        Message::TableAck
    ));
    let ping = [0, 0, 0, 0x50, 1, 2, 3, 4, 0x12, 0x34, 0x56, 0x78];
    assert!(matches!(
        control::decode(&ping, 50, 200).unwrap(),
        Message::Ping {
            correlation: 0x01020304,
            word2: 0x12345678
        }
    ));
    for wire in [&control[..], &[0, 0, 0, 0x42][..], &ping[..]] {
        for length in 0..wire.len() {
            assert!(control::decode(&wire[..length], 50, 200).is_err());
        }
        let mut trailing = wire.to_vec();
        trailing.push(0);
        assert!(control::decode(&trailing, 50, 200).is_err());
    }
    assert!(control::decode(&[0, 0, 0, 0x99], 50, 200).is_err());
}

#[test]
fn tables_require_negotiated_capacity_and_caller_budget_without_legacy_guessing() {
    let wire = table(50, &[], &[]);
    assert!(control::decode(&wire, 50, 49).is_err());
    assert!(control::decode(&wire, 49, 200).is_err());
    assert!(control::decode(&wire, 0, 200).is_err());
    assert!(control::decode(&wire, u16::MAX, 200).is_err());
    assert!(control::decode(&table(10, &[], &[]), 10, 200).is_err());
    let mut legacy = vec![0; 172];
    legacy[3] = 0x41;
    assert!(control::decode(&legacy, 50, 200).is_err());
    assert!(control::decode(&table(11, &[], &[]), 11, 11).is_ok());
    assert!(control::decode(&table(200, &[], &[]), 200, 200).is_ok());
}

#[test]
fn malformed_update_invalidates_stale_tables_and_keeps_lockout() {
    let valid = table(50, &[], &[[0, 0, 0, 2, 0xa0, 0xa0, 0xa0, 2]]);
    let mut bad_kind = valid.clone();
    bad_kind[7] = 3;
    let mut bad_scope = valid.clone();
    bad_scope[4..12].copy_from_slice(&[0, 0, 0, 2, 8, 6, 0x50, 4]);
    let mut trailing = valid.clone();
    trailing.push(0);
    for invalid in [
        bad_kind,
        bad_scope,
        valid[..valid.len() - 1].to_vec(),
        trailing,
    ] {
        let mut inbox = PolicyInbox::default();
        inbox.receive(&valid, 50, 200).unwrap();
        assert!(inbox.tables().is_some());
        assert!(inbox.receive(&invalid, 50, 200).is_err());
        assert!(inbox.tables().is_none());
        assert!(inbox.storage_lockout());
    }
}

#[test]
fn storage_marker_is_deny_only_and_lockout_survives_table_replacement() {
    let marker = [0, 0, 0, 2, 0xa0, 0xa0, 0xa0, 0];
    let mut inbox = PolicyInbox::default();
    inbox.receive(&table(50, &[marker], &[]), 50, 200).unwrap();
    assert!(!inbox.storage_lockout());
    for scope in 0..4 {
        let mut deny = marker;
        deny[7] = scope;
        inbox.receive(&table(50, &[], &[deny]), 50, 200).unwrap();
        assert!(inbox.storage_lockout());
        inbox.receive(&table(50, &[], &[]), 50, 200).unwrap();
        assert!(inbox.storage_lockout());
    }
}

#[test]
fn client_control_clears_tables_and_never_implies_blanket_authorization() {
    for value in [0u32, 2, u32::MAX] {
        let mut fresh = PolicyInbox::default();
        let mut wire = vec![0, 0, 0, 0x40];
        wire.extend_from_slice(&value.to_be_bytes());
        fresh.receive(&wire, 50, 200).unwrap();
        assert!(!fresh.storage_lockout());
        assert!(fresh.tables().is_none());
    }
    let mut inbox = PolicyInbox::default();
    let valid = table(50, &[[0, 0, 0, 2, 0xff, 0xff, 0xff, 3]], &[]);
    for value in [0, 1, 2, u32::MAX] {
        inbox.receive(&valid, 50, 200).unwrap();
        let mut wire = vec![0, 0, 0, 0x40];
        wire.extend_from_slice(&value.to_be_bytes());
        inbox.receive(&wire, 50, 200).unwrap();
        assert!(inbox.tables().is_none());
        assert_eq!(inbox.storage_lockout(), value != 0);
    }
    // Control value 0 after lockout cannot clear it.
    inbox
        .receive(&[0, 0, 0, 0x40, 0, 0, 0, 0], 50, 200)
        .unwrap();
    assert!(inbox.storage_lockout());
}

#[test]
fn replacement_drops_old_entries_while_ping_and_ack_preserve_receipt() {
    let mut inbox = PolicyInbox::default();
    let first = table(50, &[[0, 0, 0, 1, 0x12, 0x34, 0xab, 0xcd]], &[]);
    inbox.receive(&first, 50, 200).unwrap();
    inbox
        .receive(&[0, 0, 0, 0x50, 0, 0, 0, 7, 0, 0, 0, 0], 50, 200)
        .unwrap();
    inbox.receive(&[0, 0, 0, 0x42], 50, 200).unwrap();
    assert!(matches!(
        inbox.tables().unwrap().allow()[0],
        Rule::VidPid { .. }
    ));
    inbox.receive(&table(50, &[], &[]), 50, 200).unwrap();
    assert_eq!(inbox.tables().unwrap().allow()[0], Rule::Unused);
    assert!(inbox.receive(&[0, 0, 0, 0x99], 50, 200).is_err());
    assert!(inbox.tables().is_none());
}
