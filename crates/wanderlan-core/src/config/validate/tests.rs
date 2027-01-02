use crate::config::{
    Changes, ConfigFile, Diagnostic, Loaded, Network, Severity, check, fingerprint, has_errors,
    ifname_error, load, parse_network, render_local, render_network,
};

const EXAMPLE_NETWORK: &str = include_str!("../testdata/network-v1.toml");
const EXAMPLE_LOCAL: &str = include_str!("../../../../../packaging/examples/local.toml");
const LOCAL: &str = "self = \"haus2\"\ntrunk = \"ens19\"\n";

/// One-based line of the first occurrence of `needle` after `after`.
fn line_of(text: &str, after: &str, needle: &str) -> usize {
    let start = text.find(after).expect("anchor present");
    let pos = start + text[start..].find(needle).expect("needle present");
    text[..pos].matches('\n').count() + 1
}

fn errors(network: &str, local: &str) -> Vec<Diagnostic> {
    match load(network, local) {
        Ok(outcome) => panic!("expected errors, got {:?}", outcome.loaded),
        Err(diags) => diags.into_iter().filter(Diagnostic::is_error).collect(),
    }
}

fn single_error(network: &str, local: &str) -> Diagnostic {
    let errs = errors(network, local);
    assert_eq!(errs.len(), 1, "expected exactly one error, got: {errs:#?}");
    errs.into_iter().next().expect("one error")
}

fn assert_error(network: &str, line: usize, contains: &str) {
    let err = single_error(network, LOCAL);
    assert_eq!(err.file, ConfigFile::Network);
    assert!(
        err.message.contains(contains),
        "message {:?} does not contain {contains:?}",
        err.message
    );
    assert_eq!(err.line, Some(line), "wrong line for {err}");
    assert!(
        err.to_string()
            .starts_with(&format!("network.toml:{line}: error: "))
    );
}

#[test]
fn example_is_valid() {
    let outcome = load(EXAMPLE_NETWORK, EXAMPLE_LOCAL).expect("example loads");
    // A network of an earlier version: its mappings at the server haus3
    // still load (and work), they only warn.
    let warnings: Vec<&str> = outcome
        .warnings
        .iter()
        .map(|w| w.message.as_str())
        .collect();
    assert_eq!(
        warnings,
        [
            "map #1: site \"haus3\" is a server: VLAN mappings are only on the trunk of a client (the end of its tunnel to its server); new ones are refused, remove this one (wanderlan map del haus3 20)",
            "map #2: site \"haus3\" is a server: VLAN mappings are only on the trunk of a client (the end of its tunnel to its server); new ones are refused, remove this one (wanderlan map del haus3 30)",
        ]
    );
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("example must be configured");
    };
    assert_eq!(cfg.self_name(), "haus2");
    assert_eq!(cfg.trunk(), "ens19");
    assert_eq!(cfg.network.sites.len(), 4);
    assert_eq!(cfg.network.maps.len(), 2);
    assert_eq!(cfg.network.vlans.to_string(), "10-50");
    assert_eq!(cfg.network.commit_timeout.as_secs(), 60);
    assert_eq!(cfg.network.mtu_probe_interval.as_secs(), 300);
    assert_eq!(cfg.network.mss, None);
    assert_eq!(cfg.network.control_port, 51821);
}

#[test]
fn render_roundtrip_is_identical() {
    let network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let text = render_network(&network);
    let again = parse_network(&text).unwrap().network.unwrap();
    assert_eq!(network, again);
    assert_eq!(text, render_network(&again));

    let local = crate::config::parse_local(EXAMPLE_LOCAL, Some(&network))
        .unwrap()
        .local;
    let text = render_local(&local, Some(&network));
    assert_eq!(
        crate::config::parse_local(&text, Some(&network))
            .unwrap()
            .local,
        local
    );
    // The sites are identities now, with their names as comments.
    assert!(text.contains("  # haus2\n"), "{text}");
}

#[test]
fn the_tuning_of_the_box_reads_back_and_rejects_what_it_does_not_know() {
    use crate::config::{
        AskPublicAddress, ConntrackSkip, FastStop, LoopLimit, LoopReturn, PathGuard, Priority,
        RelayFreshStart, RelayMacCheck, RelayShare, RpsMode, Shape, Storm, UserGuard,
    };
    let network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let mut local = crate::config::parse_local(EXAMPLE_LOCAL, Some(&network))
        .unwrap()
        .local;
    // The defaults are not written.
    let text = render_local(&local, Some(&network));
    for key in [
        "rps_",
        "skip_conntrack",
        "shape",
        "fast_stop",
        "spanning_tree",
        "loop_guard",
        "user_guard",
        "pmtu_guard",
        "relay_share",
        "relay_mac_check",
        "relay_fresh_start",
        "ask_public_address",
    ] {
        assert!(!text.contains(key), "{key} in {text}");
    }
    assert_eq!(
        [local.rps_transport, local.rps_trunk, local.rps_tunnel],
        [RpsMode::Auto; 3]
    );
    let explicit = format!("{EXAMPLE_LOCAL}rps_trunk = \"auto\"\n");
    assert_eq!(
        crate::config::parse_local(&explicit, Some(&network))
            .unwrap()
            .local,
        local
    );
    local.rps_transport = RpsMode::Off;
    local.rps_trunk = RpsMode::On;
    local.rps_tunnel = RpsMode::Off;
    local.skip_conntrack = ConntrackSkip::All;
    local.shape = Shape::Rate(1_500_000_000);
    local.storm = Storm::Limit(1000);
    local.storm_vlans = [(20, Storm::Limit(5000)), (40, Storm::Off)].into();
    local.loop_guard = LoopLimit::Rate(300);
    local.loop_guard_return = LoopReturn::After(std::time::Duration::from_secs(5400));
    local.fast_stop = FastStop::Off;
    local.spanning_tree = crate::config::SpanningTree::Pass;
    local.user_guard = UserGuard::Off;
    local.pmtu_guard = PathGuard::Off;
    local.relay_share = RelayShare::Count(4000);
    local.relay_mac_check = RelayMacCheck::Off;
    local.relay_fresh_start = RelayFreshStart::Off;
    local.ask_public_address = AskPublicAddress::Off;
    local.priority = [(20, Priority::Voice), (40, Priority::Bulk)].into();
    let text = render_local(&local, Some(&network));
    for line in [
        "rps_transport = \"off\"",
        "rps_trunk = \"on\"",
        "rps_tunnel = \"off\"",
        "skip_conntrack = \"all\"",
        "shape = \"1.5gbit\"",
        "storm = 1000\n",
        "[storm_vlans]\n20 = 5000\n40 = \"off\"\n",
        "loop_guard = 300\n",
        "loop_guard_return = \"1h30m\"\n",
        "fast_stop = \"off\"\n",
        "spanning_tree = \"pass\"\n",
        "user_guard = \"off\"\n",
        "pmtu_guard = \"off\"\n",
        "relay_share = 4000\n",
        "relay_mac_check = \"off\"\n",
        "relay_fresh_start = \"off\"\n",
        "ask_public_address = \"off\"\n",
        "[priority]\n20 = \"voice\"\n40 = \"bulk\"\n",
    ] {
        assert!(text.contains(line), "{line} in {text}");
    }
    assert_eq!(
        crate::config::parse_local(&text, Some(&network))
            .unwrap()
            .local,
        local
    );
    let wrong = format!("{EXAMPLE_LOCAL}rps_transport = \"sometimes\"\n");
    let Err(diags) = crate::config::parse_local(&wrong, Some(&network)) else {
        panic!("an unknown value is an error");
    };
    assert!(
        diags.iter().any(|d| d
            .message
            .contains("rps_transport: \"sometimes\" is not off, on or auto")),
        "{diags:?}"
    );
    let wrong = format!("{EXAMPLE_LOCAL}shape = \"fast\"\n");
    let Err(diags) = crate::config::parse_local(&wrong, Some(&network)) else {
        panic!("an unknown value is an error");
    };
    assert!(
        diags.iter().any(|d| d
            .message
            .contains("shape: \"fast\" is not off, auto or a rate")),
        "{diags:?}"
    );
    // A limit is frames per second (also in quotes) or "off", of a VLAN.
    let quoted = format!("{EXAMPLE_LOCAL}storm = \"50\"\n");
    let parsed = crate::config::parse_local(&quoted, Some(&network)).unwrap();
    assert_eq!(parsed.local.storm, Storm::Limit(50));
    let off = format!("{EXAMPLE_LOCAL}loop_guard = \"off\"\nloop_guard_return = \"never\"\n");
    let parsed = crate::config::parse_local(&off, Some(&network)).unwrap();
    assert_eq!(
        (parsed.local.loop_guard, parsed.local.loop_guard_return),
        (LoopLimit::Off, LoopReturn::Never)
    );
    for (wrong, says) in [
        ("loop_guard = 0", "loop_guard: \"0\" is not auto, off or"),
        (
            "loop_guard_return = \"1s\"",
            "loop_guard_return: \"1s\" is not auto, never or a time",
        ),
        ("fast_stop = \"on\"", "fast_stop: \"on\" is not auto or off"),
        (
            "spanning_tree = \"drop\"",
            "spanning_tree: \"drop\" is not auto or pass",
        ),
        (
            "user_guard = \"auto\"",
            "user_guard: \"auto\" is not on or off",
        ),
        (
            "pmtu_guard = \"1280\"",
            "pmtu_guard: \"1280\" is not on or off",
        ),
        (
            "relay_share = 0",
            "relay_share: \"0\" is not auto or connections",
        ),
        (
            "relay_mac_check = \"auto\"",
            "relay_mac_check: \"auto\" is not on or off",
        ),
        (
            "relay_fresh_start = \"on\"",
            "relay_fresh_start: \"on\" is not auto or off",
        ),
        (
            "ask_public_address = \"never\"",
            "ask_public_address: \"never\" is not on or off",
        ),
        ("storm = 0", "storm must be between 1 and 100000000, got 0"),
        (
            "storm = \"often\"",
            "storm: \"often\" is not off or frames per second",
        ),
        (
            "[storm_vlans]\n5000 = 10",
            "storm_vlans: \"5000\" is not a VLAN ID",
        ),
        (
            "[storm_vlans]\n20 = \"on\"",
            "storm_vlans 20: \"on\" is not off",
        ),
        (
            "[priority]\n20 = \"fast\"",
            "priority 20: \"fast\" is not voice, video or bulk",
        ),
        (
            "[priority]\n0 = \"voice\"",
            "priority: \"0\" is not a VLAN ID",
        ),
    ] {
        let Err(diags) =
            crate::config::parse_local(&format!("{EXAMPLE_LOCAL}{wrong}\n"), Some(&network))
        else {
            panic!("{wrong} is an error");
        };
        assert!(diags.iter().any(|d| d.message.contains(says)), "{diags:?}");
    }
    // Classes without a shaper: a warning.
    let warned = |local: &crate::config::Local| {
        crate::config::validate(&network, Some(local))
            .iter()
            .any(|d| !d.is_error() && d.message.contains("shape is off"))
    };
    assert!(!warned(&local), "with a shaper");
    local.shape = Shape::Off;
    assert!(warned(&local), "without one");
    // An entry for a VLAN the site does not have (haus2: 20 and 30): a
    // warning each, at its line.
    let outcome = load(EXAMPLE_NETWORK, &render_local(&local, Some(&network))).unwrap();
    let foreign: Vec<_> = outcome
        .warnings
        .iter()
        .filter(|d| d.message.contains("has no VLAN"))
        .map(|d| (d.path.as_str(), d.message.as_str(), d.line.is_some()))
        .collect();
    assert_eq!(
        foreign,
        [
            (
                "storm_vlans.40",
                "[storm_vlans] 40: site \"haus2\" has no VLAN 40 (network.toml); this limit has no effect",
                true
            ),
            (
                "priority.40",
                "[priority] 40: site \"haus2\" has no VLAN 40 (network.toml); this class has no effect",
                true
            ),
        ]
    );
}

#[test]
fn fingerprint_ignores_revision_and_formatting() {
    let network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let mut bumped = network.clone();
    bumped.revision = 42;
    assert_eq!(fingerprint(&network), fingerprint(&bumped));
    let reformatted = parse_network(&render_network(&network))
        .unwrap()
        .network
        .unwrap();
    assert_eq!(fingerprint(&network), fingerprint(&reformatted));
    let mut changed = network.clone();
    changed.sites[0].name = "heim2".into();
    assert_ne!(fingerprint(&network), fingerprint(&changed));
    assert_eq!(fingerprint(&network).len(), 64);
}

#[test]
fn template_without_settings_is_unconfigured() {
    let network = "# all commented out\n# [network]\n";
    let local = "# self = \"x\"\n";
    let outcome = load(network, local).unwrap();
    assert!(matches!(
        outcome.loaded,
        Loaded::Unconfigured { network: None, .. }
    ));
}

#[test]
fn self_without_network_is_an_error() {
    let err = single_error("", LOCAL);
    assert!(err.message.contains("contains no network configuration"));
}

#[test]
fn unconfigured_local_with_network_still_validates_network() {
    let outcome = load(EXAMPLE_NETWORK, "").unwrap();
    assert!(matches!(
        outcome.loaded,
        Loaded::Unconfigured {
            network: Some(_),
            ..
        }
    ));
    let bad = EXAMPLE_NETWORK.replace("address = \"10.8.0.2\"", "address = \"nope\"");
    assert!(load(&bad, "").is_err());
}

#[test]
fn syntax_error_has_line() {
    let network = EXAMPLE_NETWORK.replace("name = \"buero\"", "name = buero");
    let err = single_error(&network, LOCAL);
    assert_eq!(err.line, Some(line_of(&network, "", "name = buero")));
}

#[test]
fn unknown_key_is_rejected_with_line() {
    let network = EXAMPLE_NETWORK.replace("address = \"10.8.0.2\"", "adress = \"10.8.0.2\"");
    let err = single_error(&network, LOCAL);
    assert!(err.message.contains("adress"), "{err}");
    assert_eq!(err.line, Some(line_of(&network, "", "adress")));
}

#[test]
fn wrong_type_is_rejected_with_line() {
    let network = EXAMPLE_NETWORK.replace("shared = 30", "shared = \"30\"");
    let err = single_error(&network, LOCAL);
    assert_eq!(err.line, Some(line_of(&network, "local = 130", "shared")));
}

#[test]
fn duplicate_site_name() {
    let network = EXAMPLE_NETWORK.replace("name = \"haus3\"", "name = \"haus2\"");
    let errs = errors(&network, LOCAL);
    assert!(
        errs.iter()
            .any(|e| e.message.contains("\"haus2\" is defined twice")
                && e.line
                    == Some(line_of(
                        &network,
                        "address = \"10.8.0.11\"",
                        "name = \"haus2\""
                    )))
    );
}

#[test]
fn duplicate_address() {
    let network = EXAMPLE_NETWORK.replace("10.8.0.12", "10.8.0.11");
    let line = line_of(&network, "name = \"haus3\"", "address");
    assert_error(&network, line, "already used by site \"haus2\"");
}

#[test]
fn invalid_address() {
    let network = EXAMPLE_NETWORK.replace("10.8.0.2\"", "10.8.0.300\"");
    let line = line_of(&network, "", "10.8.0.300");
    assert_error(&network, line, "is not an IP address");
    let network = EXAMPLE_NETWORK.replace("10.8.0.2\"", "255.255.255.255\"");
    let line = line_of(&network, "", "255.255.255.255");
    assert_error(&network, line, "not a usable unicast address");
}

/// The example network with every site at an IPv6 address.
fn ipv6_network() -> String {
    EXAMPLE_NETWORK
        .replace("\"10.8.0.1\"", "\"2001:db8::1\"")
        .replace("\"10.8.0.2\"", "\"2001:DB8:0:0::2\"")
        .replace("\"10.8.0.11\"", "\"fd00:8::11\"")
        .replace("\"10.8.0.12\"", "\"2001:db8::12\"")
}

#[test]
fn a_network_runs_over_ipv6() {
    let network = ipv6_network();
    let outcome = load(&network, LOCAL).expect("valid over IPv6");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured");
    };
    let buero = cfg.network.named("buero").next().unwrap();
    assert_eq!(
        buero.address,
        "2001:db8::2".parse::<std::net::IpAddr>().unwrap()
    );
    // Written in the canonical form of RFC 5952.
    let text = render_network(&cfg.network);
    assert!(text.contains("address = \"2001:db8::2\""), "{text}");
    assert!(!text.contains("DB8"), "{text}");
}

#[test]
fn ipv6_addresses_the_tunnels_cannot_use_are_refused() {
    for (address, why) in [
        ("fe80::2", "link-local"),
        ("::ffff:10.8.0.2", "IPv4-mapped"),
        ("ff02::1", "not a usable unicast address"),
        ("::", "not a usable unicast address"),
        ("::1", "not a usable unicast address"),
    ] {
        let network = ipv6_network().replace("\"2001:DB8:0:0::2\"", &format!("\"{address}\""));
        let line = line_of(&network, "", &format!("\"{address}\""));
        assert_error(&network, line, why);
    }
}

#[test]
fn both_ends_of_a_tunnel_need_one_family() {
    // One server over IPv4 among servers over IPv6: one error per tunnel,
    // each at the site that comes later.
    let network = ipv6_network().replace("\"2001:db8::12\"", "\"10.8.0.12\"");
    let errs = errors(&network, LOCAL);
    assert_eq!(errs.len(), 3, "{errs:#?}");
    let line = line_of(&network, "", "10.8.0.12");
    for err in &errs {
        assert!(err.message.contains("same family"), "{err}");
        assert_eq!(err.line, Some(line), "{err}");
    }
    // A client is reported at the client.
    let mixed = EXAMPLE_NETWORK
        .replace("\"10.8.0.1\"", "\"2001:db8::1\"")
        .replace("# uplink = \"heim\"", "uplink = \"heim\"");
    let errs = errors(&mixed, LOCAL);
    assert!(
        errs.iter().all(|e| e.message.contains("same family")
            || e.message.contains("has the family of its address")),
        "{errs:#?}"
    );
    let heim = line_of(&mixed, "", "2001:db8::1");
    assert!(
        errs.iter()
            .any(|e| e.message.starts_with("site \"haus3\"") && e.line != Some(heim))
    );
}

#[test]
fn the_table_name_of_older_versions_is_read() {
    // Older versions call the table [mesh]; their files and the views their
    // daemons send still work, and the file is written as [network].
    let network = EXAMPLE_NETWORK.replace("[network]", "[mesh]");
    assert_ne!(network, EXAMPLE_NETWORK);
    let outcome = load(&network, LOCAL).expect("the old table name is valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured");
    };
    let text = render_network(&cfg.network);
    assert!(text.contains("\n[network]\n"), "{text}");
}

#[test]
fn old_role_and_hub_keys_are_ignored_with_a_warning() {
    let network = EXAMPLE_NETWORK.replace(
        "name = \"haus2\"\n",
        "name = \"haus2\"\nrole = \"spoke\"\nhub = \"heim\"\n",
    );
    let outcome = load(&network, LOCAL).expect("old keys do not make the file invalid");
    let warnings: Vec<_> = outcome
        .warnings
        .iter()
        .filter(|w| w.message.contains("no longer used"))
        .collect();
    assert_eq!(warnings.len(), 2, "{:?}", outcome.warnings);
    assert_eq!(
        warnings[0].line,
        Some(line_of(&network, "name = \"haus2\"", "role"))
    );
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured");
    };
    assert_eq!(cfg.network.sites.len(), 4);
    assert!(!render_network(&cfg.network).contains("role"));
}

#[test]
fn a_single_site_is_a_valid_network() {
    let network = "[network]\nvlans = \"10\"\n\n[[site]]\nname = \"a\"\naddress = \"10.0.0.1\"\n";
    let outcome = load(network, "self = \"a\"\ntrunk = \"eth0\"\n").expect("valid");
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
}

#[test]
fn site_vlans_are_parsed_and_rendered() {
    let outcome = load(EXAMPLE_NETWORK, LOCAL).expect("example loads");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured");
    };
    let haus2 = cfg.network.by_name("haus2").expect("haus2");
    assert_eq!(cfg.network.vlans_of(haus2).to_string(), "20,30");
    let heim = cfg.network.by_name("heim").expect("heim");
    assert_eq!(cfg.network.vlans_of(heim).to_string(), "10-50");
    assert!(render_network(&cfg.network).contains("vlans = \"20,30\""));
}

#[test]
fn invalid_site_vlans_have_a_line() {
    let network = EXAMPLE_NETWORK.replace("vlans = \"20,30\"", "vlans = \"20,5000\"");
    let line = line_of(&network, "name = \"haus2\"", "vlans");
    assert_error(
        &network,
        line,
        "site \"haus2\": vlans: VLAN ID 5000 is outside 1-4094",
    );
}

#[test]
fn map_target_must_be_a_vlan_of_the_site() {
    let network = EXAMPLE_NETWORK.replace(
        "name = \"haus3\"\naddress = \"10.8.0.12\"\n",
        "name = \"haus3\"\naddress = \"10.8.0.12\"\nvlans = \"30\"\n",
    );
    let line = line_of(&network, "local = \"native\"", "shared");
    assert_error(
        &network,
        line,
        "source VLAN 20 is not one of the VLANs of site \"haus3\" (30)",
    );
}

#[test]
fn invalid_site_name() {
    let network = EXAMPLE_NETWORK
        .replace("name = \"haus3\"", "name = \"Haus_3\"")
        .replace("site = \"haus3\"", "site = \"Haus_3\"");
    let line = line_of(&network, "", "name = \"Haus_3\"");
    assert_error(&network, line, "may only contain a-z");
    let long = "averyveryverylongname";
    let network = EXAMPLE_NETWORK
        .replace("name = \"haus3\"", &format!("name = \"{long}\""))
        .replace("site = \"haus3\"", &format!("site = \"{long}\""));
    let line = line_of(&network, "", long);
    assert_error(&network, line, "longer than 12 characters");
}

#[test]
fn shared_vid_must_be_in_range() {
    let network = EXAMPLE_NETWORK.replace("shared = 30", "shared = 60");
    let line = line_of(&network, "", "shared = 60");
    assert_error(
        &network,
        line,
        "source VLAN 60 is not one of the VLANs of site \"haus3\" (10-50)",
    );
}

#[test]
fn at_most_one_native_mapping_per_site() {
    let network = EXAMPLE_NETWORK.replace("local = 130", "local = \"native\"");
    let line = line_of(&network, "shared = 20", "local = \"native\"");
    assert_error(
        &network,
        line,
        "site \"haus3\" has more than one native mapping",
    );
}

#[test]
fn two_locals_onto_one_shared_vlan() {
    let network = EXAMPLE_NETWORK.replace("shared = 30", "shared = 20");
    let line = line_of(&network, "local = 130", "shared = 20");
    assert_error(&network, line, "maps source VLAN 20 twice");
}

#[test]
fn duplicate_local_vid() {
    let network =
        format!("{EXAMPLE_NETWORK}\n[[map]]\nsite = \"haus3\"\nlocal = 130\nshared = 40\n");
    let line = line_of(&network, "shared = 30", "local = 130");
    assert_error(&network, line, "uses mapped VLAN 130 twice");
}

#[test]
fn map_onto_itself() {
    let network = EXAMPLE_NETWORK.replace("local = 130", "local = 30");
    let errs = errors(&network, LOCAL);
    assert!(
        errs.iter()
            .any(|e| e.message.contains("mapped onto itself"))
    );
}

#[test]
fn map_site_must_exist() {
    let network = EXAMPLE_NETWORK.replacen("site = \"haus3\"", "site = \"haus9\"", 1);
    let line = line_of(&network, "", "site = \"haus9\"");
    assert_error(&network, line, "site \"haus9\" does not exist");
}

#[test]
fn local_vid_inside_shared_range_is_a_warning() {
    let network = example_with_client().replace("local = 130", "local = 15");
    let outcome = load(&network, LOCAL).expect("only a warning");
    assert_eq!(outcome.warnings.len(), 1);
    let w = &outcome.warnings[0];
    assert_eq!(w.severity, Severity::Warning);
    assert_eq!(w.line, Some(line_of(&network, "", "local = 15")));
}

#[test]
fn vlan_list_syntax_and_errors() {
    let network = EXAMPLE_NETWORK.replace("vlans = \"10-50\"", "vlans = [10, \"20-50\"]");
    assert!(load(&network, LOCAL).is_ok());
    let network = EXAMPLE_NETWORK.replace("vlans = \"10-50\"", "vlans = \"10-5000\"");
    let line = line_of(&network, "", "vlans");
    assert_error(&network, line, "outside 1-4094");
    let network = EXAMPLE_NETWORK.replace("vlans = \"10-50\"", "vlans = []");
    assert_error(&network, line, "empty VLAN list");
}

#[test]
fn without_vlans_everything_passes() {
    for network in [
        EXAMPLE_NETWORK.replace("vlans = \"10-50\"", ""),
        EXAMPLE_NETWORK.replace("vlans = \"10-50\"", "vlans = \"\""),
        EXAMPLE_NETWORK.replace("vlans = \"10-50\"", "vlans = \"all\""),
    ] {
        let outcome = load(&network, LOCAL).expect("valid");
        let Loaded::Configured(cfg) = outcome.loaded else {
            panic!("configured");
        };
        assert!(cfg.network.vlans.is_all());
        assert!(render_network(&cfg.network).contains("vlans = \"all\""));
    }
    // An empty list of a site means the default of the network.
    let network = EXAMPLE_NETWORK.replace("vlans = \"20,30\"", "vlans = \"\"");
    let Loaded::Configured(cfg) = load(&network, LOCAL).unwrap().loaded else {
        panic!("configured");
    };
    assert_eq!(cfg.network.by_name("haus2").unwrap().vlans, None);
}

#[test]
fn vlan_1_is_the_native_vlan_and_no_mapping_target() {
    let network = EXAMPLE_NETWORK.replace("shared = 30", "shared = 1");
    let line = line_of(&network, "local = 130", "shared = 1");
    assert_error(&network, line, "VLAN 1 is the native VLAN");
    let network = EXAMPLE_NETWORK.replace("local = 130", "local = 1");
    let line = line_of(&network, "", "local = 1");
    assert_error(&network, line, "write \"native\" as the mapped VLAN");
}

#[test]
fn durations_and_mss() {
    let network = EXAMPLE_NETWORK.replace("commit_timeout = \"60s\"", "commit_timeout = \"soon\"");
    let line = line_of(&network, "", "commit_timeout");
    assert_error(&network, line, "is not a duration");
    let network = EXAMPLE_NETWORK.replace("commit_timeout = \"60s\"", "commit_timeout = \"2s\"");
    assert_error(&network, line, "between 10s and 1h");
    let network = EXAMPLE_NETWORK.replace("# mss = 1300", "mss = 100");
    let line = line_of(&network, "", "mss = 100");
    assert_error(&network, line, "network.mss must be between 536 and 1460");
    let network = EXAMPLE_NETWORK.replace("# mss = 1300", "mss = 1300");
    assert!(load(&network, LOCAL).is_ok());
}

#[test]
fn self_must_exist() {
    let err = single_error(EXAMPLE_NETWORK, "self = \"haus9\"\ntrunk = \"ens19\"\n");
    assert_eq!(err.file, ConfigFile::Local);
    assert_eq!(err.line, Some(1));
    assert!(err.message.contains("self = \"haus9\" is not a site"));
    assert!(err.to_string().starts_with("local.toml:1: error: "));
}

#[test]
fn trunk_is_checked() {
    let err = single_error(EXAMPLE_NETWORK, "self = \"haus2\"\n");
    assert!(err.message.contains("trunk is missing"));
    let err = single_error(EXAMPLE_NETWORK, "self = \"haus2\"\ntrunk = \"vx-heim\"\n");
    assert_eq!(err.line, Some(2));
    assert!(err.message.contains("managed by wanderlan"));
    let err = single_error(
        EXAMPLE_NETWORK,
        "self = \"haus2\"\ntrunk = \"a-very-long-ifname\"\n",
    );
    assert!(err.message.contains("longer than 15"));
}

#[test]
fn interface_names_have_safe_characters_only() {
    for name in [
        "eth0",
        "enp3s0f1np1",
        "enx02005e005301",
        "eth0.100",
        "br-lan",
        "tun_home",
        "wan@if2",
        "He-ipv6",
    ] {
        assert_eq!(ifname_error(name), None, "{name}");
    }
    for name in [
        "",
        ".",
        "..",
        "a b",
        "a/b",
        "a:b",
        "a\"b",
        "a'b",
        "a;b",
        "{a}",
        "a*",
        "a$b",
        "a\\b",
        "a#b",
        "a,b",
        "ä0",
        "a\n",
        "a\u{1b}[2J",
        "\u{1b}[2J and more than 15",
    ] {
        let msg = ifname_error(name).expect(name);
        assert!(!msg.contains(char::is_control), "{msg:?}");
    }
    // That of an uplink comes with the network, from any site: none ends
    // the name in the rules of the box.
    let network = |uplink: &str| {
        format!(
            "[network]\nvlans = \"10-20\"\n\n[site.site1]\naddress = \"192.0.2.3\"\n\n[site.site2]\naddress = \"192.0.2.4\"\nserver = \"site1\"\nbreakout = {{ 20 = {{ uplink = '{uplink}' }} }}\n"
        )
    };
    let local = "self = \"site2\"\ntrunk = \"ens19\"\n";
    assert!(load(&network("wan@if2"), local).is_ok());
    let err = single_error(&network("e\"accept;#"), local);
    assert!(
        err.message
            .contains("uplink: \"e\\\"accept;#\" is not a valid interface name"),
        "{err}"
    );
}

#[test]
fn local_unknown_key() {
    let errs = errors(
        EXAMPLE_NETWORK,
        "self = \"haus2\"\ntrunk = \"ens19\"\nwg_port = 1\n",
    );
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].line, Some(3));
}

#[test]
fn check_without_local() {
    assert!(!has_errors(&check(EXAMPLE_NETWORK, None)));
    let bad = EXAMPLE_NETWORK.replace("site = \"haus3\"", "site = \"nope\"");
    let diags = check(&bad, None);
    assert!(has_errors(&diags));
    assert!(diags[0].line.is_some());
    assert!(has_errors(&check("# nothing\n", None)));
}

#[test]
fn reports_multiple_errors_at_once() {
    let network = EXAMPLE_NETWORK
        .replace("address = \"10.8.0.12\"", "address = \"10.8.0.11\"")
        .replace("shared = 30", "shared = 60");
    assert_eq!(errors(&network, LOCAL).len(), 2);
}

#[test]
fn network_model_validation_without_text() {
    // The TUI validates the model directly; paths identify the field.
    let mut network: Network = parse_network(&example_with_client())
        .unwrap()
        .network
        .unwrap();
    network.sites[0].vlans = Some(crate::config::VlanSet::new());
    let diags = crate::config::validate(&network, None);
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].path.as_str(), "site[0].vlans");
    assert_eq!(diags[0].line, None);
}

const CLIENTS: &str = r#"
[network]

[[site]]
name = "hq"
address = "10.8.0.1"

[[site]]
name = "office"
address = "10.0.10.5"
managed_by = "hq"

[[site]]
name = "site2"
address = "10.8.0.2"
uplink = "hq"
"#;

#[test]
fn uplinks_make_clients_and_old_configurations_are_migrated() {
    let network = parse_network(CLIENTS).unwrap().network.unwrap();
    // No `uplink`, but invited by hq: a client of hq.
    assert_eq!(network.by_name("office").unwrap().uplink, Some("hq".into()));
    assert_eq!(network.by_name("site2").unwrap().uplink, Some("hq".into()));
    assert_eq!(network.by_name("hq").unwrap().uplink, None);
    // Who changes the tunnel: before `changes`, the manager alone (its
    // server), with the site itself if released; no manager: both.
    assert_eq!(network.by_name("office").unwrap().changes, Changes::Server);
    assert_eq!(network.by_name("site2").unwrap().changes, Changes::Both);
    for (extra, changes) in [
        ("self_managed = true\n", Changes::Both),
        ("changes = \"client\"\n", Changes::Client),
    ] {
        let text = CLIENTS.replace(
            "managed_by = \"hq\"\n",
            &format!("managed_by = \"hq\"\n{extra}"),
        );
        let n = parse_network(&text).unwrap().network.unwrap();
        assert_eq!(n.by_name("office").unwrap().changes, changes, "{extra}");
    }
    let wrong = CLIENTS.replace("uplink = \"hq\"", "uplink = \"hq\"\nchanges = \"boss\"");
    let err = single_error(&wrong, "self = \"hq\"\ntrunk = \"ens19\"\n");
    assert!(
        err.message
            .contains("changes: \"boss\" is not server, client or both"),
        "{err}"
    );
    assert_eq!(
        err.line,
        Some(line_of(&wrong, "name = \"site2\"", "changes"))
    );
    // Written explicitly from now on; the canonical form reads back the same.
    let text = render_network(&network);
    let hq = pid("hq");
    assert_eq!(
        text.matches(&format!("server = \"{hq}\"  # hq")).count(),
        2,
        "{text}"
    );
    assert!(text.contains("changes = \"server\"\n") && text.contains("changes = \"both\"\n"));
    assert!(!text.contains("managed_by"), "{text}");
    assert_eq!(parse_network(&text).unwrap().network.unwrap(), network);
    // A server with a manager stays a server: no `server`, in the file and
    // in the form the sites exchange.
    let mut server = network.clone();
    server.sites[1].uplink = None;
    server.sites[1].changes = Changes::default();
    let text = render_network(&server);
    let office = pid("office");
    assert!(
        text.contains(&format!(
            "[site.\"{office}\"]  # no box has joined as this site yet\nname = \"office\"\naddress = \"10.0.10.5\"\n\n"
        )),
        "{text}"
    );
    assert_eq!(parse_network(&text).unwrap().network.unwrap(), server);
    assert_eq!(crate::config::render_network(&server), text);
}

#[test]
fn uplinks_must_lead_to_a_server() {
    let local = "self = \"hq\"\ntrunk = \"ens19\"\n";
    let unknown = CLIENTS.replace("uplink = \"hq\"", "uplink = \"nowhere\"");
    let err = single_error(&unknown, local);
    assert!(
        err.message.contains("server \"nowhere\" is not a site"),
        "{err}"
    );
    assert_eq!(
        err.line,
        Some(line_of(&unknown, "name = \"site2\"", "uplink"))
    );
    let itself = CLIENTS.replace("uplink = \"hq\"", "uplink = \"site2\"");
    assert!(
        single_error(&itself, local)
            .message
            .contains("cannot be its own server")
    );
    let looped = CLIENTS
        .replace("uplink = \"hq\"", "uplink = \"office\"")
        .replace(
            "managed_by = \"hq\"",
            "managed_by = \"hq\"\nuplink = \"site2\"",
        );
    let errs = errors(&looped, local);
    assert!(
        errs.iter().any(|e| e
            .message
            .contains("the servers form a loop: office -> site2 -> office")),
        "{errs:#?}"
    );
}

#[test]
fn a_loop_of_servers_is_named_at_each_of_its_sites() {
    let site = |name: &str, server: &str, last: u8| {
        format!("[site.{name}]\naddress = \"10.0.0.{last}\"\nserver = \"{server}\"\n")
    };
    // Two loops; "x" hangs off the first one, "y" off "x".
    let network = [
        "[network]\nvlans = \"10-20\"\n[site.hq]\naddress = \"10.0.0.1\"\n".to_string(),
        site("y", "x", 2),
        site("x", "a", 3),
        site("a", "b", 4),
        site("b", "c", 5),
        site("c", "a", 6),
        site("d", "e", 7),
        site("e", "d", 8),
        site("z", "hq", 9),
    ]
    .concat();
    let network = parse_network(&network).unwrap().network.unwrap();
    let loops: Vec<(String, String)> = crate::config::validate(&network, None)
        .into_iter()
        .filter(Diagnostic::is_error)
        .map(|e| (e.path.to_string(), e.message))
        .collect();
    let a_loop = |i: usize, names: &str| {
        (
            crate::config::FieldPath::site_field(i, "uplink").to_string(),
            format!("the servers form a loop: {names}"),
        )
    };
    assert_eq!(
        loops,
        [
            a_loop(3, "a -> b -> c -> a"),
            a_loop(4, "b -> c -> a -> b"),
            a_loop(5, "c -> a -> b -> c"),
            a_loop(6, "d -> e -> d"),
            a_loop(7, "e -> d -> e"),
        ]
    );
}

#[test]
fn a_tunnel_can_have_its_own_trunk() {
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\ntrunk = \"ens20\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(cfg.trunk_for("heim".into()), "ens20");
    assert_eq!(cfg.trunk_for("buero".into()), "ens19");
    // The canonical form keeps it and reads back the same.
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    let heim = crate::identity::SiteId::provisional("heim");
    assert!(
        rendered.contains(&format!(
            "# The tunnel to \"heim\" has its own trunk (a segment of its own).\n[tunnels.\"{heim}\"]\ntrunk = \"ens20\""
        )),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
}

#[test]
fn a_tunnel_can_be_set_to_run_through_nat() {
    use crate::config::TunnelPin;
    // Alone in its table, and next to a trunk.
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nmode = \"nat\"\n\n[tunnels.buero]\ntrunk = \"ens20\"\nmode = \"nat\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(cfg.local.tunnel_pin("heim".into()), TunnelPin::Nat);
    assert_eq!(cfg.local.tunnel_pin("buero".into()), TunnelPin::Nat);
    assert_eq!(cfg.local.tunnel_pin("haus3".into()), TunnelPin::Auto);
    let heim = crate::identity::SiteId::provisional("heim");
    assert!(!cfg.local.tunnel_trunks.contains_key(&heim));
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    assert!(
        rendered.contains(&format!(
            "# The tunnel to \"heim\" always runs through NAT (one flow).\n[tunnels.\"{heim}\"]\nmode = \"nat\"\n"
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains("trunk = \"ens20\"\nmode = \"nat\"\n"),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    // `auto` is the default: read, never written back.
    let auto = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nmode = \"auto\"\n";
    let outcome = load(EXAMPLE_NETWORK, auto).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert!(cfg.local.tunnel_modes.is_empty());
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    assert!(
        !rendered.contains("tunnels") && !rendered.contains("mode"),
        "{rendered}"
    );
    // Another word: an error that says which ones there are.
    let wrong = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nmode = \"direct\"\n";
    let err = single_error(EXAMPLE_NETWORK, wrong);
    assert_eq!(err.file, ConfigFile::Local);
    assert_eq!(err.line, Some(5));
    assert!(
        err.message
            .contains("the mode of the tunnel to \"heim\": \"direct\" is no tunnel mode")
            && err.message.contains("\"nat\"")
            && err.message.contains("\"auto\""),
        "{err}"
    );
    // A site that is no peer: a warning.
    let nowhere = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.nowhere]\nmode = \"nat\"\n";
    let outcome = load(EXAMPLE_NETWORK, nowhere).expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("this mode is not used")),
        "{:?}",
        outcome.warnings
    );
}

#[test]
fn a_tunnel_has_a_loss_budget_of_its_own() {
    use crate::config::LossBudget;
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nloss_budget = \"1.5 %\"\n\n[tunnels.buero]\nmode = \"nat\"\nloss_budget = \"off\"\n\n[tunnels.haus3]\nloss_budget = \"auto\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(
        cfg.local.loss_budget("heim".into()),
        LossBudget::Percent(150)
    );
    assert_eq!(cfg.local.loss_budget("buero".into()), LossBudget::Off);
    assert_eq!(cfg.local.loss_budget("haus3".into()), LossBudget::Auto);
    // The canonical form: `auto` is never written.
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    let heim = crate::identity::SiteId::provisional("heim");
    assert!(
        rendered.contains(&format!(
            "# The tunnel to \"heim\" has a loss budget of its own (retransmitted segments).\n[tunnels.\"{heim}\"]\nloss_budget = \"1.5%\"\n"
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains("mode = \"nat\"\nloss_budget = \"off\"\n") && !rendered.contains("auto"),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    // Out of range: an error at its line that says the range.
    let wrong = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nloss_budget = \"20%\"\n";
    let err = single_error(EXAMPLE_NETWORK, wrong);
    assert_eq!((err.file, err.line), (ConfigFile::Local, Some(5)));
    assert!(
        err.message
            .starts_with("the loss budget of the tunnel to \"heim\": ")
            && err.message.contains("0.1 % to 10 %"),
        "{err}"
    );
    // The same tunnel by its name and by its identity: refused.
    let twice = format!(
        "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nloss_budget = \"1%\"\n\n[tunnels.\"{heim}\"]\nloss_budget = \"2%\"\n"
    );
    let err = single_error(EXAMPLE_NETWORK, &twice);
    assert!(err.message.contains("is listed twice"), "{err}");
    // A site that is no peer: a warning.
    let nowhere =
        "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.nowhere]\nloss_budget = \"1%\"\n";
    let outcome = load(EXAMPLE_NETWORK, nowhere).expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("this loss budget is not used")),
        "{:?}",
        outcome.warnings
    );
}

#[test]
fn a_tunnel_has_a_relay_queue_of_its_own() {
    use crate::config::RelayQueue;
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nrelay_queue = \"10 ms\"\n\n[tunnels.buero]\nloss_budget = \"off\"\nrelay_queue = \"0\"\n\n[tunnels.haus3]\nrelay_queue = \"auto\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(cfg.local.relay_queue("heim".into()), RelayQueue::Ms(10));
    assert_eq!(cfg.local.relay_queue("buero".into()), RelayQueue::Off);
    assert_eq!(cfg.local.relay_queue("haus3".into()), RelayQueue::Auto);
    // The canonical form: `auto` is never written, `0` is `off`.
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    let heim = crate::identity::SiteId::provisional("heim");
    assert!(
        rendered.contains(&format!(
            "# The lane relay keeps its queue toward \"heim\" short (latency first).\n[tunnels.\"{heim}\"]\nrelay_queue = \"10ms\"\n"
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains("loss_budget = \"off\"\nrelay_queue = \"off\"\n")
            && !rendered.contains("auto"),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    // Out of range: an error at its line that says the range.
    let wrong = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nrelay_queue = \"2000ms\"\n";
    let err = single_error(EXAMPLE_NETWORK, wrong);
    assert_eq!((err.file, err.line), (ConfigFile::Local, Some(5)));
    assert!(
        err.message
            .starts_with("the relay queue of the tunnel to \"heim\": ")
            && err.message.contains("1 to 1000 ms"),
        "{err}"
    );
    // A site that is no peer: a warning.
    let nowhere =
        "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.nowhere]\nrelay_queue = \"off\"\n";
    let outcome = load(EXAMPLE_NETWORK, nowhere).expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("this relay queue is not used")),
        "{:?}",
        outcome.warnings
    );
}

#[test]
fn a_tunnel_has_a_split_size_of_its_own() {
    use crate::config::SplitSize;
    // As a text or a number, as other sizes and counts are.
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nsplit_size = 1452\n\n[tunnels.buero]\nrelay_queue = \"off\"\nsplit_size = \"off\"\n\n[tunnels.haus3]\nsplit_size = \"auto\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    let size = |cfg: &crate::config::Config, site: &str| cfg.local.split_size(site.into());
    assert_eq!(size(&cfg, "heim"), SplitSize::Bytes(1452));
    assert_eq!(size(&cfg, "buero"), SplitSize::Off);
    assert_eq!(size(&cfg, "haus3"), SplitSize::Auto);
    // The canonical form: the default is never written.
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    let heim = crate::identity::SiteId::provisional("heim");
    assert!(
        rendered.contains(&format!(
            "# How large the packets are for what does not fit the path to \"heim\" whole.\n[tunnels.\"{heim}\"]\nsplit_size = \"1452\"\n"
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains("relay_queue = \"off\"\nsplit_size = \"off\"\n")
            && !rendered.contains("auto"),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    // Out of range: an error at its line that says the range.
    let wrong = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nsplit_size = 900\n";
    let err = single_error(EXAMPLE_NETWORK, wrong);
    assert_eq!((err.file, err.line), (ConfigFile::Local, Some(5)));
    assert!(
        err.message
            .starts_with("the split size of the tunnel to \"heim\": ")
            && err.message.contains("1280 to 1500 bytes"),
        "{err}"
    );
    // A site that is no peer: a warning.
    let nowhere =
        "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.nowhere]\nsplit_size = \"off\"\n";
    let outcome = load(EXAMPLE_NETWORK, nowhere).expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("this split size is not used")),
        "{:?}",
        outcome.warnings
    );
}

#[test]
fn a_tunnel_has_a_shape_of_its_own() {
    use crate::config::Shape;
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\nshape = \"auto\"\n\n[tunnels.heim]\nshape = \"90mbit\"\n\n[tunnels.buero]\nshape = \"off\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(cfg.local.shape_of("heim".into()), Shape::Rate(90_000_000));
    assert_eq!(cfg.local.shape_of("buero".into()), Shape::Off);
    assert_eq!(cfg.local.shape_of("haus3".into()), Shape::Auto, "the box");
    // `off` is written: it is not the same as following the box.
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    assert!(
        rendered.contains("shape = \"90mbit\"\n") && rendered.contains("shape = \"off\"\n"),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    // Not a rate: an error at its line.
    let wrong = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nshape = \"fast\"\n";
    let err = single_error(EXAMPLE_NETWORK, wrong);
    assert_eq!((err.file, err.line), (ConfigFile::Local, Some(5)));
    // A site that is no peer: a warning.
    let nowhere = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.nowhere]\nshape = \"off\"\n";
    let outcome = load(EXAMPLE_NETWORK, nowhere).expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("this shape is not used")),
        "{:?}",
        outcome.warnings
    );
}

#[test]
fn a_tunnel_has_wireguard_lanes_of_its_own() {
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nlanes = 3\n\n[tunnels.buero]\nloss_budget = \"off\"\nlanes = 1\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(cfg.local.lanes("heim".into()), Some(3));
    // One is kept as written: never more than one, whatever the other end
    // sets; a tunnel without the key follows its other end.
    assert_eq!(cfg.local.lanes("buero".into()), Some(1));
    assert_eq!(cfg.local.lanes("haus3".into()), None);
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    let heim = crate::identity::SiteId::provisional("heim");
    assert!(
        rendered.contains(&format!(
            "# The tunnel to \"heim\" has 3 WireGuard lanes (set here).\n[tunnels.\"{heim}\"]\nlanes = 3\n"
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains("loss_budget = \"off\"\nlanes = 1\n"),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    // Out of range: an error at its line that says the range.
    for wrong in ["0", "17", "\"2\""] {
        let text =
            format!("self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nlanes = {wrong}\n");
        let err = single_error(EXAMPLE_NETWORK, &text);
        assert_eq!(
            (err.file, err.line),
            (ConfigFile::Local, Some(5)),
            "{wrong}: {err}"
        );
    }
    let err = single_error(
        EXAMPLE_NETWORK,
        "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nlanes = 17\n",
    );
    assert!(err.message.contains("between 1 and 16"), "{err}");
    // A site that is no peer: a warning.
    let nowhere = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.nowhere]\nlanes = 2\n";
    let outcome = load(EXAMPLE_NETWORK, nowhere).expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("this lanes setting is not used")),
        "{:?}",
        outcome.warnings
    );
}

#[test]
fn a_tunnel_can_override_fixed_box_lanes_with_auto_or_another_number() {
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\nlanes = 16\n[tunnels.heim]\nlanes = \"auto\"\n[tunnels.buero]\nlanes = 1\n";
    let Loaded::Configured(cfg) = load(EXAMPLE_NETWORK, local).unwrap().loaded else {
        panic!("configured")
    };
    assert_eq!(cfg.local.lanes("haus3".into()), Some(16));
    assert_eq!(cfg.local.lanes("heim".into()), None);
    assert_eq!(cfg.local.lanes("buero".into()), Some(1));
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    let Loaded::Configured(again) = load(EXAMPLE_NETWORK, &rendered).unwrap().loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    for wrong in ["0", "17", "\"16\""] {
        let bad = local.replace("lanes = 16", &format!("lanes = {wrong}"));
        assert!(load(EXAMPLE_NETWORK, &bad).is_err());
    }
}

#[test]
fn how_a_tunnel_finds_its_lanes_is_set_for_the_box_and_for_the_tunnel() {
    use crate::config::{LaneFrom, LaneKey, LaneRetest, LaneStart};
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\nlanes_max = 8\nlanes_cpu = false\nlanes_retest = \"never\"\n\n[tunnels.heim]\nlanes = \"auto\"\nlanes_max = 4\nlanes_start = \"cores\"\nlanes_cpu = \"on\"\nlanes_gain = \"15 %\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(cfg.local.lanes("heim".into()), None, "explicit auto");
    let heim = cfg.local.lane_auto("heim".into());
    assert_eq!((heim.min, heim.max, heim.gain), (2, Some(4), 15));
    assert_eq!(heim.start, LaneStart::Cores);
    assert!(heim.cpu);
    assert_eq!(heim.retest, LaneRetest::Never);
    assert_eq!(heim.from(LaneKey::Retest), LaneFrom::Box);
    assert_eq!(heim.from(LaneKey::Start), LaneFrom::Tunnel);
    let other = cfg.local.lane_auto("buero".into());
    assert_eq!((other.max, other.cpu), (Some(8), false));
    // Written back as set, also where it is the default.
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    let id = crate::identity::SiteId::provisional("heim");
    assert!(
        rendered.contains("lanes_max = 8\nlanes_cpu = \"off\"\nlanes_retest = \"never\"\n"),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "# How the tunnel to \"heim\" finds its number of WireGuard lanes by itself.\n[tunnels.\"{id}\"]\nlanes = \"auto\"\nlanes_max = 4\nlanes_start = \"cores\"\nlanes_cpu = \"on\"\nlanes_gain = \"15%\"\n"
        )),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    // A value out of range, and those that contradict each other: an error
    // at the line to change.
    for (lines, line, says) in [
        (
            "lanes_min = 0\n",
            3,
            "lanes_min: \"0\" is no least number of lanes",
        ),
        (
            "lanes_retest = \"10s\"\n",
            3,
            "lanes_retest: \"10s\": a test comes again after",
        ),
        (
            "lanes_max = 2\nlanes_min = 4\n",
            4,
            "lanes_min: the least number of lanes, 4 (set on the box), is above the most, 2 (set on the box)",
        ),
        (
            "lanes_min = 4\n\n[tunnels.heim]\nlanes_gain = 20\nlanes_max = 2\n",
            7,
            "lanes_max of the tunnel to \"heim\": the least number of lanes, 4 (set on the box), is above the most, 2 (set for the tunnel)",
        ),
        (
            "\n[tunnels.heim]\nlanes_max = 4\nlanes_start = 8\n",
            6,
            "the number of lanes to start with, 8 (set for the tunnel), is above the most, 4 (set for the tunnel)",
        ),
        (
            "\n[tunnels.heim]\nlanes = \"many\"\n",
            5,
            "\"many\" is not \"auto\"",
        ),
    ] {
        let text = format!("self = \"haus2\"\ntrunk = \"ens19\"\n{lines}");
        let err = single_error(EXAMPLE_NETWORK, &text);
        assert_eq!(
            (err.file, err.line),
            (ConfigFile::Local, Some(line)),
            "{err}"
        );
        assert!(err.message.contains(says), "{err}");
    }
    // Beside a fixed number, and for a site that is no peer: a warning.
    for (lines, says) in [
        (
            "[tunnels.heim]\nlanes = 3\nlanes_min = 2\n",
            "has a fixed number of lanes (lanes = 3); lanes_min is not used",
        ),
        (
            "[tunnels.nowhere]\nlanes_gain = \"20%\"\n",
            "this setting of its lanes is not used",
        ),
    ] {
        let text = format!("self = \"haus2\"\ntrunk = \"ens19\"\n\n{lines}");
        let outcome = load(EXAMPLE_NETWORK, &text).expect("only a warning");
        assert!(
            outcome.warnings.iter().any(|w| w.message.contains(says)),
            "{:?}",
            outcome.warnings
        );
    }
}

#[test]
fn a_tunnel_can_be_reached_at_another_address() {
    use crate::identity::SiteId;
    // Alone in its table, and next to a mode.
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\naddress = \"203.0.113.20\"\n\n[tunnels.buero]\nmode = \"nat\"\naddress = \" 203.0.113.21 \"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    assert!(
        !outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("address")),
        "{:?}",
        outcome.warnings
    );
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    let reach = |cfg: &crate::config::Config, name: &str| {
        cfg.reach(cfg.network.by_name(name).expect("site"))
            .to_string()
    };
    assert_eq!(reach(&cfg, "heim"), "203.0.113.20");
    assert_eq!(reach(&cfg, "buero"), "203.0.113.21");
    assert_eq!(reach(&cfg, "haus3"), "10.8.0.12");
    assert!(cfg.local.pinned_nat("buero".into()));
    // The canonical form keeps it and reads back the same.
    let rendered = render_local(&cfg.local, Some(&cfg.network));
    let heim = SiteId::provisional("heim");
    assert!(
        rendered.contains(&format!(
            "# This box reaches \"heim\" at the address below, not at its address in the network.\n[tunnels.\"{heim}\"]\naddress = \"203.0.113.20\"\n"
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains("mode = \"nat\"\naddress = \"203.0.113.21\"\n"),
        "{rendered}"
    );
    let again = load(EXAMPLE_NETWORK, &rendered).expect("valid");
    let Loaded::Configured(again) = again.loaded else {
        panic!("configured")
    };
    assert_eq!(again.local, cfg.local);
    // No address: an error at its line; nor one of its own.
    for (value, says) in [
        ("router.example", "\"router.example\" is not an IP address"),
        ("224.0.0.1", "224.0.0.1 is not a usable unicast address"),
    ] {
        let wrong = format!(
            "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\naddress = \"{value}\"\n"
        );
        let err = single_error(EXAMPLE_NETWORK, &wrong);
        assert_eq!(err.file, ConfigFile::Local);
        assert_eq!(err.line, Some(5), "{err}");
        assert!(
            err.message
                .starts_with("the address of the tunnel to \"heim\": ")
                && err.message.contains(says),
            "{err}"
        );
    }
    // What depends on the network only warns (a sync is never refused for
    // it), and the address in the network applies.
    let unused = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\naddress = \"2001:db8::7\"\n\n[tunnels.nowhere]\naddress = \"203.0.113.22\"\n\n[tunnels.haus3]\naddress = \"10.8.0.12\"\n";
    let outcome = load(EXAMPLE_NETWORK, unused).expect("only warnings");
    let warnings: Vec<&str> = outcome
        .warnings
        .iter()
        .map(|w| w.message.as_str())
        .collect();
    for says in [
        "this box would reach \"heim\" over IPv6 (2001:db8::7), but the tunnel runs over IPv4; this address is not used",
        "there is no tunnel to \"nowhere\" (not a peer of this site); this address is not used",
        "\"haus3\" has this address in the network anyway; the line changes nothing",
    ] {
        assert!(warnings.contains(&says), "{warnings:#?}");
    }
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(reach(&cfg, "heim"), "10.8.0.1");
    // Nor for a client of this site (left behind when it became one).
    let client =
        "self = \"heim\"\ntrunk = \"ens19\"\n\n[tunnels.haus3]\naddress = \"203.0.113.23\"\n";
    let outcome = load(&example_with_client(), client).expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("\"haus3\" is a client of this site")),
        "{:?}",
        outcome.warnings
    );
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(reach(&cfg, "haus3"), "10.8.0.12");
}

#[test]
fn the_trunk_of_a_tunnel_is_checked() {
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\ntrunk = \"vx-heim\"\n";
    let err = single_error(EXAMPLE_NETWORK, local);
    assert_eq!(err.file, ConfigFile::Local);
    assert!(err.message.contains("managed by wanderlan"), "{err}");
    assert_eq!(err.line, Some(5));
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\nport = 1\n";
    assert_eq!(errors(EXAMPLE_NETWORK, local).len(), 1, "unknown key");
    // A site that is no peer: a warning, the entry is not used.
    let local = "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.nowhere]\ntrunk = \"ens20\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.severity == Severity::Warning
                && w.message.contains("no tunnel to \"nowhere\"")),
        "{:?}",
        outcome.warnings
    );
}

#[test]
fn own_vlans_are_checked() {
    let network = CLIENTS.replace(
        "uplink = \"hq\"",
        "uplink = \"hq\"\nvlans = \"13\"\nown_vlans = \"native,50\"",
    ) + "\n[[map]]\nsite = \"site2\"\nlocal = \"native\"\nshared = 13\n";
    let err = single_error(&network, "self = \"hq\"\ntrunk = \"ens19\"\n");
    assert!(
        err.message.contains("own_vlans cannot contain native"),
        "{err}"
    );
    let fine = network.replace("own_vlans = \"native,50\"", "own_vlans = \"13,50\"");
    let outcome = load(&fine, "self = \"hq\"\ntrunk = \"ens19\"\n").expect("only a warning");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("own_vlans 13 are already VLANs")),
        "{:?}",
        outcome.warnings
    );
    let parsed = parse_network(&fine).unwrap().network.unwrap();
    let text = render_network(&parsed);
    assert!(text.contains("own_vlans = \"13,50\""), "{text}");
}

#[test]
fn tunnel_limits_are_read_written_and_checked() {
    let network = format!(
        "{EXAMPLE_NETWORK}\n[[tunnel]]\nbetween = [\"heim\", \"buero\"]\nvlans = \"20-30\"\n\n[[tunnel]]\nbetween = [\"haus2\", \"heim\"]\nvlans = \"none\"\n"
    );
    let outcome = load(&network, LOCAL).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured");
    };
    let limit = cfg
        .network
        .tunnel_limit("buero".into(), "heim".into())
        .expect("limit");
    assert_eq!(limit.to_string(), "20-30");
    assert!(
        cfg.network
            .tunnel_limit("heim".into(), "haus2".into())
            .expect("none")
            .is_empty()
    );
    // Three servers: both limits at heim, the first of them.
    let text = render_network(&cfg.network);
    assert!(
        text.contains(&format!(
            "tunnel_vlans = {{ \"{}\" = \"20-30\", \"{}\" = \"none\" }}  # buero, haus2\n",
            pid("buero"),
            pid("haus2")
        )),
        "{text}"
    );
    let again = parse_network(&text).unwrap().network.unwrap();
    assert_eq!(again.tunnels, cfg.network.tunnels);
    assert_ne!(
        fingerprint(&again),
        fingerprint(&Network {
            tunnels: Vec::new(),
            ..again.clone()
        })
    );
}

#[test]
fn wrong_tunnel_limits_are_errors() {
    for (entry, contains) in [
        (
            "between = [\"heim\"]\nvlans = \"20\"",
            "exactly two site names",
        ),
        (
            "between = [\"heim\", \"heim\"]\nvlans = \"20\"",
            "not \"heim\" with itself",
        ),
        (
            "between = [\"heim\", \"nowhere\"]\nvlans = \"20\"",
            "site \"nowhere\" does not exist",
        ),
        ("between = [\"heim\", \"buero\"]", "vlans (e.g."),
        (
            "between = [\"heim\", \"buero\"]\nvlans = \"5000\"",
            "tunnel #1: vlans:",
        ),
    ] {
        let network = format!("{EXAMPLE_NETWORK}\n[[tunnel]]\n{entry}\n");
        let err = single_error(&network, LOCAL);
        assert!(err.message.contains(contains), "{err}");
        assert!(err.line.is_some(), "{err}");
    }
    let twice = format!(
        "{EXAMPLE_NETWORK}\n[[tunnel]]\nbetween = [\"heim\", \"buero\"]\nvlans = \"20\"\n\n[[tunnel]]\nbetween = [\"buero\", \"heim\"]\nvlans = \"30\"\n"
    );
    let err = single_error(&twice, LOCAL);
    assert!(
        err.message.contains("is limited twice (tunnel #1 and #2)"),
        "{err}"
    );
}

#[test]
fn several_trunk_ports_are_read_written_and_checked() {
    let local = "self = \"haus2\"\ntrunk = [\"ens19\", \"ens20\"]\n\n[tunnels.heim]\ntrunk = [\"ens21\", \"ens22\"]\n\n[tunnels.buero]\ntrunk = \"ens23\"\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured");
    };
    assert_eq!(cfg.local.trunk, ["ens19", "ens20"]);
    assert_eq!(cfg.trunk(), "ens19");
    assert_eq!(cfg.trunk_ports_for("heim".into()), ["ens21", "ens22"]);
    assert_eq!(
        cfg.trunk_ports_for("haus3".into()),
        ["ens19", "ens20"],
        "the default ports"
    );
    let text = render_local(&cfg.local, Some(&cfg.network));
    assert!(text.contains("trunk = [\"ens19\", \"ens20\"]\n"), "{text}");
    assert!(
        text.contains("trunk = \"ens23\"\n"),
        "one port stays a string: {text}"
    );
    assert_eq!(
        crate::config::parse_local(&text, Some(&cfg.network))
            .unwrap()
            .local,
        cfg.local,
        "round trip"
    );
}

#[test]
fn a_trunk_port_belongs_to_one_segment() {
    for (local, contains) in [
        (
            "self = \"haus2\"\ntrunk = [\"ens19\", \"ens20\"]\n\n[tunnels.heim]\ntrunk = [\"ens20\", \"ens21\"]\n",
            "\"ens20\" is a trunk port of two segments",
        ),
        (
            "self = \"haus2\"\ntrunk = [\"ens19\", \"ens19\"]\n",
            "\"ens19\" is listed twice",
        ),
        (
            "self = \"haus2\"\ntrunk = [\"ens19\", \"br0\"]\n",
            "managed by wanderlan",
        ),
        // One segment, one list: the same ports in another order would
        // name another bridge.
        (
            "self = \"haus2\"\ntrunk = [\"ens19\", \"ens20\"]\n\n[tunnels.heim]\ntrunk = [\"ens20\", \"ens19\"]\n",
            "the same ports as trunk in another order",
        ),
        (
            "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\ntrunk = []\n",
            "is empty; remove the entry",
        ),
    ] {
        let errs = errors(EXAMPLE_NETWORK, local);
        assert!(
            errs.iter().any(|e| e.message.contains(contains)),
            "{contains}: {errs:#?}"
        );
    }
    // The same list for a tunnel is the default trunk anyway: a warning.
    let local = "self = \"haus2\"\ntrunk = [\"ens19\", \"ens20\"]\n\n[tunnels.heim]\ntrunk = [\"ens19\", \"ens20\"]\n";
    let outcome = load(EXAMPLE_NETWORK, local).expect("valid");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("the default trunk anyway")),
        "{:?}",
        outcome.warnings
    );
}

#[test]
fn the_bridge_has_a_name_of_its_own() {
    let local =
        |bridge: &str| format!("self = \"haus2\"\ntrunk = \"ens19\"\nbridge = \"{bridge}\"\n");
    let configured = |local: &str| match load(EXAMPLE_NETWORK, local).expect("valid").loaded {
        Loaded::Configured(cfg) => cfg,
        Loaded::Unconfigured { .. } => panic!("configured"),
    };
    let cfg = configured(&local("lan0"));
    assert_eq!(cfg.local.bridge(), "lan0");
    assert!(render_local(&cfg.local, None).contains("\nbridge = \"lan0\"\n"));
    // The default name is no setting of its own.
    assert_eq!(configured(&local("br0")).local.bridge, None);
    // With another name, a br0 of someone else may be a trunk port.
    configured("self = \"haus2\"\ntrunk = [\"ens19\", \"br0\"]\nbridge = \"lan0\"\n");
    for (bridge, contains) in [
        ("a-very-long-ifname", "longer than 15"),
        ("wl-lan", "a name wanderlan gives its other interfaces"),
        ("vx-heim", "a name wanderlan gives its other interfaces"),
        ("wlbo10", "a name wanderlan gives its other interfaces"),
        ("ens19", "is a trunk port of this site"),
    ] {
        let err = single_error(EXAMPLE_NETWORK, &local(bridge));
        assert!(err.message.contains(contains), "{bridge}: {err}");
        assert!(
            err.to_string().starts_with("local.toml:3: error: "),
            "{err}"
        );
    }
    // Nor is it the uplink of a breakout.
    let network = "[network]\nvlans = \"native,10-20\"\n\n[site.hq]\naddress = \"10.8.0.1\"\n\n[site.site2]\naddress = \"10.8.0.2\"\nserver = \"hq\"\nbreakout = { 20 = { uplink = \"lan0\" } }\n";
    let err = single_error(
        network,
        "self = \"site2\"\ntrunk = \"ens19\"\nbridge = \"lan0\"\n",
    );
    assert!(
        err.message
            .contains("uplink \"lan0\" is the bridge of this site"),
        "{err}"
    );
}

// Format 2: `[site.<name>]` with `map` and `tunnel_vlans` inside, as
// people write it (and older versions did).

/// The placeholder of a site without a box, as written.
fn pid(name: &str) -> String {
    crate::identity::SiteId::provisional(name).to_string()
}

const EXAMPLE_NETWORK_2: &str = include_str!("../../../../../packaging/examples/network.toml");

/// [`EXAMPLE_NETWORK`] as the example of today: haus3 a client of heim
/// (mappings are on the trunk of a client).
fn example_with_client() -> String {
    edit(
        EXAMPLE_NETWORK,
        "# uplink = \"heim\"             # would make haus3 a client of heim",
        "uplink = \"heim\"",
    )
}

/// `text` with `from` replaced; fails if `from` is not there (a silent
/// no-op would test nothing).
fn edit(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from:?} not in the text");
    text.replacen(from, to, 1)
}

#[test]
fn both_formats_describe_the_same_network() {
    let old = parse_network(&example_with_client()).unwrap();
    let new = parse_network(EXAMPLE_NETWORK_2).unwrap();
    assert!(old.old_format());
    assert!(!new.old_format());
    assert_eq!(old.network, new.network);
    let outcome = load(EXAMPLE_NETWORK_2, EXAMPLE_LOCAL).expect("example loads");
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
}

#[test]
fn names_by_hand_are_written_back_with_identities() {
    let network = parse_network(EXAMPLE_NETWORK_2).unwrap().network.unwrap();
    let text = render_network(&network);
    assert!(
        text.contains(&format!(
            "\n[site.\"{}\"]  # no box has joined as this site yet\nname = \"haus3\"\naddress = \"10.8.0.12\"\nserver = \"{}\"  # heim\nchanges = \"both\"\nmap = {{ 20 = \"native\", 30 = 130 }}\n",
            pid("haus3"),
            pid("heim")
        )),
        "{text}"
    );
    assert!(
        !text.contains("[[site]]") && !text.contains("[site.haus3]"),
        "{text}"
    );
    let again = parse_network(&text).unwrap();
    assert_eq!(again.format, 3);
    assert_eq!(again.network.as_ref(), Some(&network));
    assert_eq!(render_network(&network), text, "canonical");
}

/// The sites exchange the form of the file, and its fingerprint is the
/// same on every site whatever the revision.
#[test]
fn the_sites_exchange_the_form_of_the_file() {
    let network = parse_network(EXAMPLE_NETWORK_2).unwrap().network.unwrap();
    let wire = crate::config::render_network(&network);
    assert_eq!(wire, render_network(&network));
    assert_eq!(parse_network(&wire).unwrap().format, 3);
    let newer = Network {
        revision: network.revision + 1,
        ..network.clone()
    };
    assert_eq!(fingerprint(&network), fingerprint(&newer));
}

#[test]
fn a_site_without_a_box_renamed_by_hand_keeps_its_references() {
    let text = edit(
        EXAMPLE_NETWORK_2,
        "[site.haus2]\naddress = \"10.8.0.11\"\n",
        "[site.haus2]\naddress = \"10.8.0.11\"\nserver = \"heim\"\n",
    );
    let network = parse_network(&text).unwrap().network.unwrap();
    let written = render_network(&network);
    // Only the name changes, the placeholder of heim stays in the file.
    let renamed = edit(&written, "name = \"heim\"", "name = \"home\"");
    let again = parse_network(&renamed).unwrap().network.unwrap();
    let home = again.by_name("home").expect("renamed");
    assert_eq!(home.id, crate::identity::SiteId::provisional("home"));
    assert_eq!(again.by_name("haus2").unwrap().uplink, Some(home.id));
    // Two sites without a box under one name are refused.
    let twice = edit(&written, "name = \"heim\"", "name = \"buero\"");
    assert!(
        parse_network(&twice)
            .unwrap_err()
            .iter()
            .any(|d| d.message.contains("defined twice")),
        "{twice}"
    );
    // Two names swapped: each site keeps what refers to it.
    let swapped = edit(
        &edit(&written, "name = \"heim\"", "name = \"tmp\""),
        "name = \"buero\"",
        "name = \"heim\"",
    );
    let swapped = edit(&swapped, "name = \"tmp\"", "name = \"buero\"");
    let again = parse_network(&swapped).unwrap().network.unwrap();
    let buero = again.by_name("buero").unwrap();
    assert_eq!(buero.address.to_string(), "10.8.0.1", "the former heim");
    assert_eq!(again.by_name("haus2").unwrap().uplink, Some(buero.id));
    // local.toml follows: haus2 keeps its own trunk for the tunnel to it.
    let local = format!(
        "self = \"{}\"\ntrunk = \"ens19\"\n\n[tunnels.\"{}\"]\ntrunk = \"ens20\"\n",
        pid("haus2"),
        pid("heim")
    );
    let outcome = load(&swapped, &local).expect("valid");
    let Loaded::Configured(cfg) = outcome.loaded else {
        panic!("configured")
    };
    assert_eq!(cfg.trunk_for(buero.id), "ens20");
}

#[test]
fn sites_keep_the_order_of_the_file() {
    let text = "[network]\nvlans = \"10\"\n\n[site.zeta]\naddress = \"10.0.0.1\"\nmap = { 30 = 130, 10 = \"native\" }\n\n[site.alpha]\naddress = \"10.0.0.2\"\n";
    let network = parse_network(text).unwrap().network.unwrap();
    let names: Vec<&str> = network.sites.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["zeta", "alpha"]);
    let shared: Vec<u16> = network.maps.iter().map(|m| m.shared).collect();
    assert_eq!(shared, [30, 10]);
}

#[test]
fn encrypted_tunnels_are_read_written_and_checked() {
    // Without the keys every tunnel is plain.
    let plain = parse_network(EXAMPLE_NETWORK_2).unwrap().network.unwrap();
    assert!(plain.encrypted.is_empty() && plain.sites.iter().all(|s| !s.encrypted));
    let text = edit(
        EXAMPLE_NETWORK_2,
        "\nserver = \"heim\"",
        "\nencrypted = true\nserver = \"heim\"",
    );
    let text = edit(
        &text,
        "[site.haus2]\naddress = \"10.8.0.11\"\n",
        "[site.haus2]\naddress = \"10.8.0.11\"\nencrypted_tunnels = [\"heim\", \"buero\"]\n",
    );
    let network = parse_network(&text).unwrap().network.unwrap();
    let (heim, buero, haus2, haus3) = (
        "heim".into(),
        "buero".into(),
        "haus2".into(),
        "haus3".into(),
    );
    assert!(network.tunnel_encrypted(heim, haus3));
    assert!(network.tunnel_encrypted(buero, haus2));
    assert!(!network.tunnel_encrypted(heim, buero));
    // Written back with the client, between servers at the first one.
    let rendered = render_network(&network);
    assert!(
        rendered.contains("changes = \"both\"\nencrypted = true\n"),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "name = \"heim\"\naddress = \"10.8.0.1\"\nencrypted_tunnels = [\"{}\"]  # haus2\n",
            pid("haus2")
        )),
        "{rendered}"
    );
    let again = parse_network(&rendered).unwrap().network.unwrap();
    assert_eq!(again, network);
    assert_ne!(fingerprint(&again), fingerprint(&plain));

    for (from, to, contains) in [
        (
            "[site.heim]\n",
            "[site.heim]\nencrypted_tunnels = [\"heim\"]\n",
            "not \"heim\" with itself",
        ),
        (
            "[site.heim]\n",
            "[site.heim]\nencrypted_tunnels = [\"nowhere\"]\n",
            "site \"nowhere\" does not exist",
        ),
        (
            "[site.heim]\n",
            "[site.heim]\nencrypted_tunnels = [\"buero\"]\n",
            "listed as encrypted twice",
        ),
    ] {
        let wrong = text.replacen("encrypted_tunnels = [\"heim\", \"buero\"]\n", "", 1);
        let wrong = edit(
            &wrong,
            "[site.buero]\n",
            "[site.buero]\nencrypted_tunnels = [\"heim\"]\n",
        );
        let err = single_error(&edit(&wrong, from, to), LOCAL);
        assert!(err.message.contains(contains), "{err}");
        assert!(err.line.is_some(), "{err}");
    }
    // No effect: a pair of a client, the flag of a server.
    let lost = edit(
        EXAMPLE_NETWORK_2,
        "[site.heim]\naddress = \"10.8.0.1\"\n",
        "[site.heim]\naddress = \"10.8.0.1\"\nencrypted = true\nencrypted_tunnels = [\"haus3\"]\n",
    );
    let warnings: Vec<String> = load(&lost, LOCAL)
        .expect("valid")
        .warnings
        .into_iter()
        .map(|w| w.message)
        .collect();
    assert!(
        warnings.iter().any(|w| w.contains("\"haus3\" is a client")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.contains("no effect at a server")),
        "{warnings:?}"
    );
    // The two ports after the tunnel port.
    let high = edit(
        &text,
        "[site.heim]\naddress = \"10.8.0.1\"\n",
        "[site.heim]\naddress = \"10.8.0.1\"\ntunnel_port = 65534\n",
    );
    let err = single_error(&high, LOCAL);
    assert!(
        err.message
            .contains("\"heim\": its tunnel port 65534 leaves no room"),
        "{err}"
    );
    // The control port apart from them: a warning, and only where the site
    // has encrypted tunnels.
    for (ports, clash) in [
        ("control_port = 51823\ntunnel_port = 51822\n", true),
        ("control_port = 51824\ntunnel_port = 51822\n", true),
        ("control_port = 51825\ntunnel_port = 51822\n", false),
        // The tunnel port of the last control ports is the one before.
        ("control_port = 65534\n", true),
    ] {
        let ports = format!("[site.heim]\naddress = \"10.8.0.1\"\n{ports}");
        for (text, clash) in [(text.as_str(), clash), (EXAMPLE_NETWORK_2, false)] {
            let text = edit(text, "[site.heim]\naddress = \"10.8.0.1\"\n", &ports);
            let warnings = load(&text, LOCAL).expect("valid").warnings;
            let warned = warnings
                .iter()
                .any(|w| w.message.contains("\"heim\": its control port"));
            assert_eq!(warned, clash, "{ports}{warnings:?}");
        }
    }
}

#[test]
fn server_and_tunnel_limits_in_format_2() {
    let text = edit(
        EXAMPLE_NETWORK_2,
        "[site.haus2]\naddress = \"10.8.0.11\"\n",
        "[site.haus2]\naddress = \"10.8.0.11\"\nserver = \"heim\"\ntunnel_vlans = { heim = \"20\" }\n",
    );
    let text = edit(
        &text,
        "[site.heim]\naddress = \"10.8.0.1\"\n",
        "[site.heim]\naddress = \"10.8.0.1\"\ntunnel_vlans = { buero = \"none\" }\n",
    );
    let network = parse_network(&text).unwrap().network.unwrap();
    assert_eq!(
        network.by_name("haus2").unwrap().uplink,
        Some("heim".into())
    );
    assert_eq!(network.tunnels.len(), 2);
    assert_eq!(
        network
            .tunnel_limit("heim".into(), "haus2".into())
            .map(ToString::to_string),
        Some("20".to_string())
    );
    assert!(
        network
            .tunnel_limit("buero".into(), "heim".into())
            .unwrap()
            .is_empty()
    );
    // Written back at the client, between two servers at the first one.
    let rendered = render_network(&network);
    let (heim, buero) = (pid("heim"), pid("buero"));
    assert!(
        rendered.contains(&format!("name = \"haus2\"\naddress = \"10.8.0.11\"\nserver = \"{heim}\"  # heim\nchanges = \"both\"\nvlans = \"20,30\"\ntunnel_vlans = {{ \"{heim}\" = \"20\" }}  # heim\n")),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "name = \"heim\"\naddress = \"10.8.0.1\"\ntunnel_vlans = {{ \"{buero}\" = \"none\" }}  # buero\n"
        )),
        "{rendered}"
    );
    assert_eq!(parse_network(&rendered).unwrap().network.unwrap(), network);
    // A manager alone does not make a site a client (only in format 1).
    let managed = edit(
        EXAMPLE_NETWORK_2,
        "[site.buero]\naddress = \"10.8.0.2\"\n",
        "[site.buero]\naddress = \"10.8.0.2\"\nmanaged_by = \"heim\"\n",
    );
    let network = parse_network(&managed).unwrap().network.unwrap();
    assert_eq!(network.by_name("buero").unwrap().uplink, None);
}

#[test]
fn format_1_files_with_a_manager_become_explicit_clients() {
    let old = edit(
        EXAMPLE_NETWORK,
        "name = \"haus2\"\naddress = \"10.8.0.11\"\n",
        "name = \"haus2\"\naddress = \"10.8.0.11\"\nmanaged_by = \"heim\"\n",
    );
    let network = parse_network(&old).unwrap().network.unwrap();
    assert_eq!(
        network.by_name("haus2").unwrap().uplink,
        Some("heim".into())
    );
    let new = render_network(&network);
    let heim = pid("heim");
    assert!(
        new.contains(&format!(
            "name = \"haus2\"\naddress = \"10.8.0.11\"\nserver = \"{heim}\"  # heim\nchanges = \"server\"\n"
        )),
        "{new}"
    );
    assert_eq!(parse_network(&new).unwrap().network.unwrap(), network);
}

#[test]
fn errors_in_format_2_name_the_line() {
    let haus3 = "[site.haus3]\naddress = \"10.8.0.12\"\n";
    for (from, to, needle, message) in [
        (
            haus3,
            "[site.haus3]\naddress = \"10.8.0.12\"\ncolour = \"red\"\n",
            "colour",
            "unknown field `colour`",
        ),
        (
            "server = \"heim\"               #",
            "server = \"\"               #",
            "server = \"\"",
            "a site without `server` is a server",
        ),
        (
            "server = \"heim\"               #",
            "server = \"nowhere\"               #",
            "server = \"nowhere\"",
            "server \"nowhere\" is not a site of the network",
        ),
        (
            "server = \"heim\"               #",
            "server = \"haus3\"               #",
            "server = \"haus3\"",
            "cannot be its own server",
        ),
        (
            "map = { 20 = \"native\", 30 = 130 }",
            "map = { 20 = \"native\", 30x = 130 }",
            "30x",
            "\"30x\" is not a VLAN ID",
        ),
        (
            "map = { 20 = \"native\", 30 = 130 }",
            "map = { 20 = \"native\", 5000 = 130 }",
            "5000",
            "\"5000\" is not a VLAN ID",
        ),
        (
            "map = { 20 = \"native\", 30 = 130 }",
            "map = { 20 = \"untagged\", 30 = 130 }",
            "\"untagged\"",
            "must be a VLAN ID or \"native\"",
        ),
        (
            "map = { 20 = \"native\", 30 = 130 }",
            "map = { 20 = \"native\", 30 = 9999 }",
            "9999",
            "must be between 1 and 4094",
        ),
        (
            "map = { 20 = \"native\", 30 = 130 }",
            "map = { 20 = \"native\", 30 = 130, 60 = 160 }",
            "60 = 160",
            "source VLAN 60 is not one of the VLANs",
        ),
        (
            haus3,
            "[site.haus3]\naddress = \"10.8.0.12\"\ntunnel_vlans = { nowhere = \"20\" }\n",
            "nowhere",
            "site \"nowhere\" does not exist",
        ),
        (
            haus3,
            "[site.haus3]\naddress = \"10.8.0.12\"\ntunnel_vlans = { haus3 = \"20\" }\n",
            "haus3 = ",
            "not \"haus3\" with itself",
        ),
        (
            haus3,
            "[site.haus3]\naddress = \"10.8.0.12\"\ntunnel_vlans = { heim = \"5000\" }\n",
            "\"5000\"",
            "tunnel_vlans: heim:",
        ),
        (
            "[site.buero]\naddress = \"10.8.0.2\"\n",
            "[site.buero]\n",
            "[site.buero]",
            "site \"buero\": address is missing",
        ),
        (
            "\n[site.heim]",
            "\n[[map]]\nsite = \"heim\"\nlocal = 5\nshared = 20\n\n[site.heim]",
            "[[map]]",
            "belongs to an older format",
        ),
    ] {
        let text = edit(EXAMPLE_NETWORK_2, from, to);
        let line = line_of(&text, "", needle);
        let err = single_error(&text, LOCAL);
        assert!(err.message.contains(message), "{message:?} not in {err}");
        assert_eq!(err.line, Some(line), "wrong line for {err}\n{text}");
    }
    // Limited at both sites.
    let both = edit(
        EXAMPLE_NETWORK_2,
        "[site.heim]\naddress = \"10.8.0.1\"\n",
        "[site.heim]\naddress = \"10.8.0.1\"\ntunnel_vlans = { buero = \"20\" }\n",
    );
    let both = edit(
        &both,
        "[site.buero]\naddress = \"10.8.0.2\"\n",
        "[site.buero]\naddress = \"10.8.0.2\"\ntunnel_vlans = { heim = \"30\" }\n",
    );
    let err = single_error(&both, LOCAL);
    assert!(err.message.contains("is limited at both sites"), "{err}");
    assert_eq!(err.line, Some(line_of(&both, "[site.buero]", "heim = ")));
}

#[test]
fn settings_of_older_versions_are_read_and_ignored() {
    let text = edit(
        EXAMPLE_NETWORK_2,
        "[site.haus2]\naddress = \"10.8.0.11\"\n",
        "[site.haus2]\naddress = \"10.8.0.11\"\nrename_by_manager = true\ntunnel_mode = \"direct\"\n",
    );
    let outcome = load(&text, EXAMPLE_LOCAL).expect("still loads");
    for field in ["rename_by_manager", "tunnel_mode"] {
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.message.contains(&format!("`{field}` is no longer used"))),
            "{field}: {:?}",
            outcome.warnings
        );
    }
    let network = parse_network(&text).unwrap().network.unwrap();
    let rendered = render_network(&network);
    assert!(!rendered.contains("rename_by_manager") && !rendered.contains("tunnel_mode"));
}

const ID_A: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
const ID_B: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

#[test]
fn site_ids_are_read_and_written_in_both_formats() {
    let network = EXAMPLE_NETWORK.replacen(
        "address = \"10.8.0.11\"",
        &format!("address = \"10.8.0.11\"\nid = \"{ID_A}\""),
        1,
    );
    let parsed = parse_network(&network).unwrap().network.unwrap();
    let site = parsed.by_name("haus2").unwrap();
    assert_eq!(site.id.to_string(), ID_A);
    assert!(parsed.sites.iter().filter(|s| s.has_identity()).count() == 1);
    let text = render_network(&parsed);
    // Its table is named by it (no placeholder comment), no `id` line.
    assert!(
        text.contains(&format!("[site.\"{ID_A}\"]\nname = \"haus2\"\n")),
        "{text}"
    );
    assert!(!text.contains("id ="), "{text}");
    assert_eq!(parse_network(&text).unwrap().network.unwrap(), parsed);
}

#[test]
fn placeholders_are_marked_and_identities_change_the_fingerprint() {
    let network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let text = render_network(&network);
    assert_eq!(
        text.matches("# no box has joined as this site yet").count(),
        4,
        "{text}"
    );
    let mut with_id = network.clone();
    let first = with_id.sites[0].id;
    with_id.rekey(first, ID_A.parse().unwrap());
    assert_eq!(
        render_network(&with_id)
            .matches("# no box has joined as this site yet")
            .count(),
        3
    );
    assert_ne!(fingerprint(&network), fingerprint(&with_id));
}

#[test]
fn an_invalid_id_has_a_line() {
    let network = EXAMPLE_NETWORK.replacen(
        "address = \"10.8.0.11\"",
        "address = \"10.8.0.11\"\nid = \"not-a-key\"",
        1,
    );
    let line = line_of(&network, "", "not-a-key");
    assert_error(&network, line, "is not a wanderlan identity");
}

#[test]
fn two_sites_with_the_same_id() {
    let network = EXAMPLE_NETWORK
        .replacen(
            "address = \"10.8.0.11\"",
            &format!("address = \"10.8.0.11\"\nid = \"{ID_A}\""),
            1,
        )
        .replacen(
            "address = \"10.8.0.12\"",
            &format!("address = \"10.8.0.12\"\nid = \"{ID_A}\""),
            1,
        );
    let line = line_of(&network, "10.8.0.12", "id = ");
    assert_error(&network, line, "have the same identity");
    let fine = network.replacen(ID_A, ID_B, 2).replacen(ID_B, ID_A, 1);
    assert!(load(&fine, LOCAL).is_ok());
}

#[test]
fn clients_with_identities_may_share_an_address() {
    // Two clients of haus2 behind the same NAT.
    let mut network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let id = |n: u8| crate::identity::SiteId::from_bytes([n; 32]);
    let address = network.sites[1].address;
    let server = network.sites[1].id;
    for (i, n) in [(2usize, 3u8), (3, 4)] {
        let old = network.sites[i].id;
        network.rekey(old, id(n));
        let site = &mut network.sites[i];
        site.address = address;
        site.uplink = Some(server);
    }
    let text = render_network(&network);
    let errs = errors(&text, LOCAL);
    assert!(
        errs.iter().any(|e| e.message.contains("already used")),
        "the server has no identity: {errs:?}"
    );
    network.rekey(server, id(2));
    assert!(load(&render_network(&network), LOCAL).is_ok());
    // Without identities they must not.
    let name = network.sites[2].name.clone();
    network.rekey(id(3), crate::identity::SiteId::provisional(&name));
    let errs = errors(&render_network(&network), LOCAL);
    assert!(
        errs.iter().any(|e| e.message.contains("already used")),
        "{errs:?}"
    );
}

#[test]
fn the_tunnel_port_follows_the_control_port_unless_set() {
    let mut network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    assert_eq!(network.tunnel_port(), 51822);
    assert!(!render_network(&network).contains("tunnel_port"));
    network.tunnel_port = Some(4000);
    let text = render_network(&network);
    assert!(text.contains("tunnel_port = 4000"), "{text}");
    assert_eq!(
        parse_network(&text).unwrap().network.unwrap().tunnel_port(),
        4000
    );
    // The tunnel port may not be the control port; the one below it may (a
    // tunnel through NAT sends from its tunnel port only).
    network.tunnel_port = Some(network.control_port);
    let errs = errors(&render_network(&network), LOCAL);
    assert!(
        errs.iter()
            .any(|e| e.message.contains("must differ from the control port")),
        "{errs:?}"
    );
    network.tunnel_port = Some(network.control_port - 1);
    assert!(load(&render_network(&network), LOCAL).is_ok());
    // At the end of the port range the tunnel port goes below.
    network.tunnel_port = None;
    network.control_port = 65534;
    assert_eq!(network.tunnel_port(), 65533);
    network.tunnel_port = Some(65535);
    assert!(!errors(&render_network(&network), LOCAL).is_empty());
}

#[test]
fn breakouts_are_read_written_and_checked() {
    let text = r#"
[network]
vlans = "native,10-20"

[site.hq]
address = "10.8.0.1"

[site.site2]
address = "10.8.0.2"
server = "hq"
breakout = { 10 = { upnp = true, natpmp = false }, 20 = { uplink = "ens20", except = ["203.0.113.9/24", "2001:db8::1"] } }
"#;
    let network = parse_network(text).unwrap().network.unwrap();
    let site2 = network.by_name("site2").unwrap();
    assert_eq!(site2.breakout.len(), 2);
    assert!(site2.breakout[&10].upnp);
    assert!(!site2.breakout[&10].natpmp);
    let twenty = &site2.breakout[&20];
    assert!(!twenty.upnp);
    // NAT-PMP is on unless switched off.
    assert!(twenty.natpmp);
    assert_eq!(twenty.uplink, Some("ens20".into()));
    let except: Vec<String> = twenty.except.iter().map(ToString::to_string).collect();
    assert_eq!(except, ["203.0.113.0/24", "2001:db8::1/128"]);
    // Both forms carry it, and read back the same.
    let line = "breakout = { 10 = { upnp = true, natpmp = false }, 20 = { uplink = \"ens20\", except = [\"203.0.113.0/24\", \"2001:db8::1/128\"] } }";
    for form in [
        render_network(&network),
        crate::config::render_network(&network),
    ] {
        assert!(form.contains(line), "{form}");
        assert_eq!(
            parse_network(&form).unwrap().network.unwrap().sites,
            network.sites
        );
    }
    // Only the VLANs of the site.
    let local = "self = \"site2\"\ntrunk = \"ens19\"\n";
    let wrong = text.replace("20 = { uplink", "30 = { uplink");
    let err = single_error(&wrong, local);
    assert!(
        err.message
            .contains("breakout: VLAN 30 is not one of the VLANs of the site"),
        "{err}"
    );
    assert_eq!(err.line, Some(line_of(&wrong, "[site.site2]", "breakout")));
    // Source VLAN 10 carried as 20 at the trunk: VLAN 20 is not there.
    let mapped = text.replace("breakout =", "map = { 10 = 20 }\nbreakout =");
    let outcome = load(&mapped, local).unwrap();
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("breakout 20 does nothing")),
        "{:#?}",
        outcome.warnings
    );
    // A trunk port is no uplink.
    let err = single_error(text, "self = \"site2\"\ntrunk = \"ens20\"\n");
    assert!(
        err.message.contains("is a trunk port of this site"),
        "{err}"
    );
    // Not an address.
    let bad = text.replace("2001:db8::1", "example.com");
    let err = single_error(&bad, local);
    assert!(
        err.message.contains("\"example.com\" is not an address"),
        "{err}"
    );
    // A server breaks out nothing: an older network with one still loads,
    // it is ignored with a warning.
    let server = text.replace(
        "address = \"10.8.0.1\"\n",
        "address = \"10.8.0.1\"\nbreakout = { 10 = {} }\n",
    );
    let outcome = load(&server, "self = \"hq\"\ntrunk = \"ens19\"\n").unwrap();
    let ignored: Vec<_> = outcome
        .warnings
        .iter()
        .filter(|w| {
            w.message
                .contains("breakout 10 is ignored: \"hq\" is a server")
        })
        .collect();
    assert_eq!(ignored.len(), 1, "{:#?}", outcome.warnings);
    // A client of site2 sees site2 as a server, without its breakout.
    let mut network = parse_network(text).unwrap().network.unwrap();
    let mut below = network.sites[1].clone();
    below.name = "site3".into();
    below.address = "10.8.0.3".parse().unwrap();
    below.uplink = Some("site2".into());
    below.id = "site3".into();
    below.breakout.clear();
    network.sites.push(below);
    let view = crate::view::view_for(&network, "site3".into());
    assert!(view.by_name("site2").unwrap().breakout.is_empty());
}

#[test]
fn the_breakout_check_is_read_written_and_checked() {
    use crate::config::{BreakoutCheck, CheckGateway, CheckMode, CheckSilent};
    let text = r#"
[network]
vlans = "native,10-20"

[site.hq]
address = "10.8.0.1"

[site.site2]
address = "10.8.0.2"
server = "hq"
breakout = { 10 = { check = "on" }, 20 = { check = "destination", check_silent = "allow", check_remember = 300, check_wait = 2000, check_gateway = ["10.20.0.1", "fe80::1"] }, 11 = { check_gateway = "02-00-5E-00-01-0A" } }
"#;
    let network = parse_network(text).unwrap().network.unwrap();
    let site2 = network.by_name("site2").unwrap();
    // "on" is the default way; what is left out, the default.
    assert_eq!(
        site2.breakout[&10].check,
        BreakoutCheck {
            mode: CheckMode::Firewall,
            ..BreakoutCheck::default()
        }
    );
    assert_eq!(
        site2.breakout[&20].check,
        BreakoutCheck {
            mode: CheckMode::Destination,
            silent: CheckSilent::Allow,
            remember_secs: 300,
            wait_ms: 2000,
            gateway: CheckGateway::parse("10.20.0.1, fe80::1").unwrap(),
            ..BreakoutCheck::default()
        }
    );
    assert_eq!(
        site2.breakout[&11].check.gateway.to_string(),
        "02:00:5e:00:01:0a"
    );
    // Written back only where it differs from the default, and read back
    // the same.
    let rendered = render_network(&network);
    assert!(
        rendered.contains("10 = { check = \"firewall\" }, 11 = { check_gateway = \"02:00:5e:00:01:0a\" }, 20 = { check = \"destination\", check_silent = \"allow\", check_remember = 300, check_wait = 2000, check_gateway = [\"10.20.0.1\", \"fe80::1\"] }"),
        "{rendered}"
    );
    assert_eq!(
        parse_network(&rendered).unwrap().network.unwrap().sites,
        network.sites
    );
    let local = "self = \"site2\"\ntrunk = \"ens19\"\n";
    for (from, to, message) in [
        (
            "check = \"on\"",
            "check = \"ttl\"",
            "breakout 10: check \"ttl\" is none of firewall, behind, destination, off",
        ),
        (
            "check_silent = \"allow\"",
            "check_silent = \"drop\"",
            "breakout 20: check_silent \"drop\" is neither block nor allow",
        ),
        (
            "check_remember = 300",
            "check_remember = 0",
            "breakout 20: check_remember 0 is not between 1 and 86400 seconds",
        ),
        (
            "check_wait = 2000",
            "check_wait = 20000",
            "breakout 20: check_wait 20000 is not between 100 and 10000 milliseconds",
        ),
        (
            "[\"10.20.0.1\", \"fe80::1\"]",
            "[\"10.20.0.1\", \"pfsense\"]",
            "breakout 20: check_gateway: \"pfsense\" is neither an address nor a MAC address",
        ),
    ] {
        let err = single_error(&text.replace(from, to), local);
        assert!(err.message.contains(message), "{err}");
    }
}

#[test]
fn strict_breakout_checks_are_read_written_and_checked() {
    use crate::config::{CheckPace, OwnOutage, OwnPace, parse_local};
    let text = r#"
[network]
vlans = "native,10-20"

[site.hq]
address = "192.0.2.3"

[site.site2]
address = "192.0.2.4"
server = "hq"
changes = "server"
breakout = { 10 = { check = "firewall", check_mode = "fast" }, 20 = { check = "firewall", check_mode = "strict", check_outage = 600, check_gateway = "10.20.0.1" } }
"#;
    let local = "self = \"site2\"\ntrunk = \"ens19\"\n";
    let network = parse_network(text).unwrap().network.unwrap();
    let site2 = network.by_name("site2").unwrap();
    assert_eq!(site2.breakout[&10].check.pace, CheckPace::Fast);
    let strict = site2.breakout[&20].check;
    assert!(strict.strict());
    assert_eq!((strict.outage_secs, strict.outage()), (Some(600), 600));
    let rendered = render_network(&network);
    assert!(
        rendered.contains("10 = { check = \"firewall\" }, 20 = { check = \"firewall\", check_mode = \"strict\", check_outage = 600, check_gateway = \"10.20.0.1\" }"),
        "{rendered}"
    );
    assert_eq!(
        parse_network(&rendered).unwrap().network.unwrap().sites,
        network.sites
    );
    for (from, to, message) in [
        (
            "\"strict\"",
            "\"slow\"",
            "breakout 20: check_mode \"slow\" is neither fast nor strict",
        ),
        (
            "check_outage = 600",
            "check_outage = 90000",
            "breakout 20: check_outage 90000 is not between 0 and 86400 seconds",
        ),
        (
            ", check_gateway = \"10.20.0.1\"",
            "",
            "breakout 20: check_mode \"strict\" needs check_gateway",
        ),
        (
            "check_outage = 600",
            "upnp = true",
            "breakout 20: check_mode \"strict\" does not go with upnp",
        ),
        (
            "check_outage = 600",
            "check_silent = \"allow\"",
            "breakout 20: check_silent \"allow\" does not go with check_mode \"strict\"",
        ),
        (
            "20 = { check = \"firewall\"",
            "20 = { check = \"off\"",
            "breakout 20: check_mode \"strict\" needs a check",
        ),
    ] {
        let err = single_error(&text.replace(from, to), local);
        assert!(err.message.contains(message), "{err}");
    }
    // A client that may change its own tunnel can end strict by itself:
    // said wherever the network is read, so at both ends.
    let warnings = |text: &str, local: &str| -> Vec<String> {
        load(text, local)
            .unwrap()
            .warnings
            .into_iter()
            .map(|d| d.message)
            .filter(|m| m.contains("strict"))
            .collect()
    };
    assert!(warnings(text, local).is_empty());
    let both = text.replace("changes = \"server\"", "changes = \"both\"");
    for local in [local, "self = \"hq\"\ntrunk = \"ens19\"\n"] {
        let said = warnings(&both, local);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].contains("can switch strict off by itself"),
            "{said:?}"
        );
    }
    // The box's own settings.
    let own = format!("{local}breakout_check_mode = \"strict\"\nbreakout_check_outage = 0\n");
    let parsed = parse_local(&own, None).unwrap().local;
    assert_eq!(parsed.breakout_check_mode, OwnPace::Strict);
    assert_eq!(parsed.breakout_check_outage, OwnOutage(Some(0)));
    let again = parse_local(&render_local(&parsed, None), None)
        .unwrap()
        .local;
    assert_eq!(again, parsed);
    // The time after a stop: seconds, or off.
    for (keep, secs) in [("0", 0), ("20", 20), ("60", 60), ("\"off\"", 0)] {
        let text = format!("{local}breakout_keep = {keep}\n");
        let parsed = parse_local(&text, None).unwrap().local;
        assert_eq!(parsed.breakout_keep.0, secs);
        let written = render_local(&parsed, None);
        assert_eq!(written.contains("breakout_keep"), secs != 60, "{written}");
        assert_eq!(parse_local(&written, None).unwrap().local, parsed);
    }
    for wrong in [
        "breakout_check_mode = \"fast\"",
        "breakout_check_outage = -1",
        "breakout_keep = 61",
        "breakout_keep = \"always\"",
    ] {
        assert!(
            parse_local(&format!("{local}{wrong}\n"), None).is_err(),
            "{wrong}"
        );
    }
}

#[test]
fn port_forwards_are_read_written_and_checked() {
    let text = r#"
[network]
vlans = "native,10-20"

[site.hq]
address = "10.8.0.1"

[site.site2]
address = "10.8.0.2"
server = "hq"
breakout = { 10 = {} }
forward = [
  { name = "web", vlan = 20, port = 443, to = "10.20.0.5:8443", from = ["198.51.100.7/24"] },
  { vlan = 10, proto = "both", port = "27015-27030", to = "10.10.0.7", reflection = false, enabled = false },
]
"#;
    let local = "self = \"site2\"\ntrunk = \"ens19\"\n";
    let network = parse_network(text).unwrap().network.unwrap();
    let forwards = &network.by_name("site2").unwrap().forward;
    assert_eq!(forwards.len(), 2);
    let (web, games) = (&forwards[0], &forwards[1]);
    assert_eq!(web.name.as_deref(), Some("web"));
    assert_eq!(
        (web.vlan, web.ports.first, web.to_port),
        (20, 443, Some(8443))
    );
    assert_eq!(web.proto, crate::config::ForwardProto::Tcp);
    assert!(web.reflection && web.enabled);
    assert_eq!(
        web.from.iter().next().unwrap().to_string(),
        "198.51.100.0/24"
    );
    assert_eq!(games.ports.to_string(), "27015-27030");
    assert!(!games.reflection && !games.enabled);
    // Both forms carry them, one per line, and read back the same.
    let lines = "forward = [\n  { name = \"web\", vlan = 20, proto = \"tcp\", port = 443, to = \"10.20.0.5:8443\", from = [\"198.51.100.0/24\"] },\n  { vlan = 10, proto = \"both\", port = \"27015-27030\", to = \"10.10.0.7\", reflection = false, enabled = false },\n]\n";
    for form in [
        render_network(&network),
        crate::config::render_network(&network),
    ] {
        assert!(form.contains(lines), "{form}");
        assert_eq!(
            parse_network(&form).unwrap().network.unwrap().sites,
            network.sites
        );
    }
    assert!(load(text, local).is_ok());
    // Two forwards on the same port.
    let twice = text.replace(
        "  { vlan = 10, proto",
        "  { vlan = 20, port = 443, to = \"10.20.0.6\" },\n  { vlan = 10, proto",
    );
    let err = single_error(&twice, local);
    assert!(
        err.message.contains("taken by the forward \"web\""),
        "{err}"
    );
    assert_eq!(
        err.line,
        Some(line_of(&twice, "[site.site2]", "{ vlan = 20, port"))
    );
    // Switched off, it takes nothing.
    assert!(
        load(
            &twice.replace(
                "to = \"10.20.0.6\" }",
                "to = \"10.20.0.6\", enabled = false }"
            ),
            local
        )
        .is_ok()
    );
    // A range keeps its numbers; IPv6 needs a breakout; the box's ports.
    for (from, to, message) in [
        (
            "to = \"10.10.0.7\"",
            "to = \"10.10.0.7:80\"",
            "a range of ports keeps its numbers",
        ),
        (
            "to = \"10.20.0.5:8443\", from = [\"198.51.100.7/24\"]",
            "to = \"[2001:db8::5]:8443\"",
            "an IPv6 device needs a breakout of VLAN 20",
        ),
        (
            "port = 443",
            "port = 51821",
            "port 51821 is its control port",
        ),
        (
            "vlan = 20",
            "vlan = 30",
            "VLAN 30 is not one of the VLANs of the site",
        ),
        (
            "to = \"10.20.0.5:8443\"",
            "to = \"192.0.0.8\"",
            "is the address of the box in the VLAN",
        ),
        (
            "from = [\"198.51.100.7/24\"]",
            "from = [\"2001:db8::/32\"]",
            "from 2001:db8::/32 is IPv6",
        ),
        ("port = 443", "port = \"9-8\"", "the first port comes first"),
    ] {
        let wrong = text.replacen(from, to, 1);
        let err = single_error(&wrong, local);
        assert!(err.message.contains(message), "{message}: {err}");
    }
    // A server forwards nothing: ignored with a warning.
    let server = text.replace(
        "address = \"10.8.0.1\"\n",
        "address = \"10.8.0.1\"\nforward = [{ vlan = 10, port = 80, to = \"10.10.0.2\" }]\n",
    );
    let outcome = load(&server, "self = \"hq\"\ntrunk = \"ens19\"\n").unwrap();
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.message.contains("is ignored: \"hq\" is a server")),
        "{:#?}",
        outcome.warnings
    );
}

#[test]
fn a_site_has_its_own_ports_and_settings() {
    let base = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let text = edit(
        EXAMPLE_NETWORK_2,
        "[site.haus2]\naddress = \"10.8.0.11\"\n",
        "[site.haus2]\naddress = \"10.8.0.11\"\ncontrol_port = 52821\n",
    );
    let local =
        format!("{LOCAL}commit_timeout = \"2m\"\nmtu_probe_interval = \"1m\"\nmss = 1300\n");
    let Loaded::Configured(cfg) = load(&text, &local).unwrap().loaded else {
        panic!("configured");
    };
    assert_eq!(cfg.control_port(), 52821);
    assert_eq!(cfg.tunnel_port(), 52822, "the one after its control port");
    assert_eq!(
        cfg.network.control_port_of("heim".into()),
        51821,
        "the others keep theirs"
    );
    assert_eq!(cfg.commit_timeout(), std::time::Duration::from_secs(120));
    assert_eq!(cfg.mtu_probe_interval(), std::time::Duration::from_secs(60));
    assert_eq!(cfg.mss(), Some(1300));
    assert!(render_network(&cfg.network).contains("control_port = 52821"));
    let rendered = render_local(&cfg.local, None);
    assert!(rendered.contains("commit_timeout = \"2m\"") && rendered.contains("mss = 1300"));
    // Without own ports the network keeps its form and fingerprint.
    assert!(!render_network(&base).contains("\ntunnel_port ="));
    // Its tunnel port must stay off its control port.
    let clash = edit(
        &text,
        "control_port = 52821\n",
        "control_port = 52821\ntunnel_port = 52821\n",
    );
    assert!(
        errors(&clash, LOCAL)
            .iter()
            .any(|e| e.message.contains("must differ from its control port"))
    );
    assert!(!errors(EXAMPLE_NETWORK, &format!("{LOCAL}mss = 100\n")).is_empty());
}

#[test]
fn two_servers_at_one_address_also_with_a_client_between() {
    let mut network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let id = |b: u8| crate::identity::SiteId::from_bytes([b; 32]);
    let addr = network.sites[0].address;
    // s0 (server), s1 (client of s0), s2 (server): all at one address.
    for i in 0..3 {
        let old = network.sites[i].id;
        network.rekey(old, id(u8::try_from(i).unwrap() + 1));
        let site = &mut network.sites[i];
        site.address = addr;
        site.uplink = None;
    }
    let first = network.sites[0].name.clone();
    network.sites[1].uplink = Some(network.sites[0].id);
    let errs: Vec<String> = crate::config::validate(&network, None)
        .into_iter()
        .filter(Diagnostic::is_error)
        .map(|d| d.message)
        .collect();
    assert!(
        errs.iter()
            .any(|e| e.contains(&format!("already used by site \"{first}\""))),
        "{errs:?}"
    );
}

#[test]
fn an_own_vlan_may_be_mapped() {
    let mut network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let site = network.maps[0].site;
    let entry = network.site_mut(site).unwrap();
    entry.own_vlans = Some("60".parse().unwrap());
    network.maps[0].shared = 60;
    let errs: Vec<Diagnostic> = crate::config::validate(&network, None)
        .into_iter()
        .filter(Diagnostic::is_error)
        .collect();
    assert!(errs.is_empty(), "{errs:?}");
}

#[test]
fn a_mapped_vlan_is_a_vlan_id() {
    let mut network = parse_network(EXAMPLE_NETWORK).unwrap().network.unwrap();
    let i = network
        .maps
        .iter()
        .position(|m| matches!(m.local, crate::config::LocalVid::Vid(_)))
        .unwrap();
    network.maps[i].local = crate::config::LocalVid::Vid(4095);
    let errs: Vec<String> = crate::config::validate(&network, None)
        .into_iter()
        .filter(Diagnostic::is_error)
        .map(|d| d.message)
        .collect();
    assert!(errs.iter().any(|e| e.contains("not a VLAN ID")), "{errs:?}");
}
