//! The manual (`man wanderlan`, section CONFIGURATION) documents every key
//! the parser takes: `packaging/man/config-keys.toml` names each of them,
//! and none that the parser does not take.

use std::collections::BTreeSet;

use serde::de::{self, DeserializeOwned, Visitor};

use super::box_interfaces::RawBoxInterface;
use super::{
    RawBreakout, RawForward, RawLocal, RawLocalTunnel, RawMap, RawNetworkFile, RawNetworkFile2,
    RawNetworkSection, RawSite, RawSite2, RawTunnel,
};
use crate::config::settings::Setting;

/// The keys of a struct that serde reads (renames and aliases included):
/// what its `Deserialize` hands to `deserialize_struct`.
fn fields<T: DeserializeOwned>() -> &'static [&'static str] {
    struct Fields<'a>(&'a mut &'static [&'static str]);
    impl<'de> de::Deserializer<'de> for Fields<'_> {
        type Error = de::value::Error;
        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _name: &'static str,
            fields: &'static [&'static str],
            _visitor: V,
        ) -> Result<V::Value, Self::Error> {
            *self.0 = fields;
            Err(de::Error::custom("only the fields are wanted"))
        }
        fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
            Err(de::Error::custom("not a struct"))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map enum identifier ignored_any
        }
    }
    let mut found: &'static [&'static str] = &[];
    let _ = T::deserialize(Fields(&mut found));
    found
}

/// Every key the parser takes, as `<file>: <table>.<key>`; the tables of
/// the sites, of their breakouts and port forwards and of the tunnels and
/// interfaces in `local.toml` without the identity or VLAN that names each
/// (`network.toml: site.breakout.uplink`).
fn parser_keys() -> BTreeSet<String> {
    let tables: [(&str, &str, &[&str]); 13] = [
        ("network.toml", "", fields::<RawNetworkFile>()),
        ("network.toml", "", fields::<RawNetworkFile2>()),
        ("network.toml", "network", fields::<RawNetworkSection>()),
        ("network.toml", "site", fields::<RawSite>()),
        ("network.toml", "site", fields::<RawSite2>()),
        ("network.toml", "site.breakout", fields::<RawBreakout>()),
        ("network.toml", "site.forward", fields::<RawForward>()),
        ("network.toml", "map", fields::<RawMap>()),
        ("network.toml", "tunnel", fields::<RawTunnel>()),
        ("local.toml", "", fields::<RawLocal>()),
        ("local.toml", "tunnels", fields::<RawLocalTunnel>()),
        ("local.toml", "interfaces", fields::<RawBoxInterface>()),
        (
            "local.toml",
            "tunnels.interfaces",
            fields::<RawBoxInterface>(),
        ),
    ];
    let mut keys = BTreeSet::new();
    for (file, table, fields) in tables {
        assert!(!fields.is_empty(), "{file}: no keys found in [{table}]");
        for key in fields {
            keys.insert(path(file, table, key));
        }
    }
    keys
}

fn path(file: &str, table: &str, key: &str) -> String {
    if table.is_empty() {
        format!("{file}: {key}")
    } else {
        format!("{file}: {table}.{key}")
    }
}

/// `packaging/man/config-keys.toml`: its tables (by `path`) and their keys.
fn documented_keys() -> (BTreeSet<String>, BTreeSet<String>) {
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/man/config-keys.toml");
    let text = std::fs::read_to_string(&file).expect("packaging/man/config-keys.toml");
    let doc: toml::Table = toml::from_str(&text).expect("config-keys.toml is TOML");
    let (mut tables, mut keys) = (BTreeSet::new(), BTreeSet::new());
    for group in doc["table"].as_array().expect("[[table]]") {
        let text = |field: &str| group[field].as_str().unwrap_or_default().to_string();
        let (file, table) = (text("file"), text("path"));
        if !table.is_empty() {
            tables.insert(path(&file, "", &table));
        }
        for key in group["key"].as_array().expect("[[table.key]]") {
            let name = key["key"].as_str().expect("key = \"…\"");
            keys.insert(path(&file, &table, name));
        }
    }
    (tables, keys)
}

#[test]
fn the_manual_documents_every_key_of_the_files() {
    let parser = parser_keys();
    let (tables, keys) = documented_keys();
    // A table is documented by a heading of its own or as a key.
    let missing: Vec<&String> = parser
        .iter()
        .filter(|k| !keys.contains(*k) && !tables.contains(*k))
        .collect();
    let unknown: Vec<&String> = keys
        .union(&tables)
        .filter(|k| !parser.contains(*k))
        .collect();
    // The settings of `wanderlan settings`: in local.toml or (the ports) in
    // the entry of the site.
    let settings: Vec<&str> = Setting::ALL
        .iter()
        .map(|s| s.key())
        .filter(|k| {
            !keys.contains(&path("local.toml", "", k))
                && !keys.contains(&path("network.toml", "site", k))
        })
        .collect();
    assert!(
        missing.is_empty() && unknown.is_empty() && settings.is_empty(),
        "packaging/man/config-keys.toml (the manual) lacks {missing:#?} and the settings \
         {settings:?}, and names {unknown:#?}, which the parser does not take; afterwards \
         generate the manual anew: WANDERLAN_REGENERATE=1 scripts/cargo.sh test -p wanderlan manual"
    );
}
