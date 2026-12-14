//! Fleet admin (decision 0015): one identity administering many nodes.

pub mod bundle;
pub mod canonical;
pub mod cert;
pub mod compile;
pub mod drift;
pub mod enrol;
pub mod index;
pub mod krl;
pub mod limits;
pub mod model;
pub mod plan;
pub mod pull;
pub mod push;
pub mod release;
pub mod releases;
pub mod store;
pub mod topology;

/// The most node-written text the admin keeps in one place (a report's string, a refusal's
/// reason, an error), and so shows: what the map and the push report both cut to.
const MAX_TEXT: usize = 256;

/// A map keyed by node name, refusing a name given twice: serde's own map keeps the last, so a
/// file could say one thing to a reader that keeps the first and another to us.
fn unique_names<'de, D, V>(
    deserializer: D,
) -> Result<std::collections::BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: serde::Deserialize<'de>,
{
    struct Unique<V>(std::marker::PhantomData<V>);
    impl<'de, V: serde::Deserialize<'de>> serde::de::Visitor<'de> for Unique<V> {
        type Value = std::collections::BTreeMap<String, V>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map of node names")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut entries = std::collections::BTreeMap::new();
            while let Some((name, value)) = map.next_entry::<String, V>()? {
                if entries.contains_key(&name) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate node name {name:?}"
                    )));
                }
                entries.insert(name, value);
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Unique(std::marker::PhantomData))
}
