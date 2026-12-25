//! Actor identity as Substrate's egress gateway asserts it.

use std::fmt;

const PREFIX: &str = "spiffe://substrate-actor.local/worker-for-actor/";
const MAX_LABEL_BYTES: usize = 63;

/// One actor, named by its atespace and name. Substrate does not give the
/// adapter an actor's UID, so a recreated actor has the same identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActorId {
    pub atespace: String,
    pub name: String,
}

impl ActorId {
    /// Parses `spiffe://substrate-actor.local/worker-for-actor/<atespace>/<name>`,
    /// the URI SAN of the certificate the gateway verified.
    #[must_use]
    pub fn from_spiffe(id: &str) -> Option<Self> {
        let (atespace, name) = id.strip_prefix(PREFIX)?.split_once('/')?;
        (valid_label(atespace) && valid_label(name)).then(|| Self {
            atespace: atespace.to_owned(),
            name: name.to_owned(),
        })
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.atespace, self.name)
    }
}

/// A DNS-1123 label, the grammar of Substrate resource names.
#[must_use]
pub fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_LABEL_BYTES
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_worker_for_actor_identities_are_accepted() {
        let actor =
            ActorId::from_spiffe("spiffe://substrate-actor.local/worker-for-actor/team-a/agent-1")
                .unwrap();
        assert_eq!(actor.to_string(), "team-a/agent-1");
        for invalid in [
            "",
            "spiffe://substrate-actor.local/actor/team-a/agent-1",
            "spiffe://other.example/worker-for-actor/team-a/agent-1",
            "spiffe://substrate-actor.local/worker-for-actor/team-a",
            "spiffe://substrate-actor.local/worker-for-actor/team-a/",
            "spiffe://substrate-actor.local/worker-for-actor/team-a/agent-1/x",
            "spiffe://substrate-actor.local/worker-for-actor/team-a/agent-1?x=1",
            "spiffe://substrate-actor.local/worker-for-actor/Team/agent",
            "spiffe://substrate-actor.local/worker-for-actor/team-a/-agent",
        ] {
            assert_eq!(ActorId::from_spiffe(invalid), None, "{invalid}");
        }
    }
}
