//! Retention policies of conversations and teams (`chat1.RetentionPolicy`), and the exploding
//! lifetime an ephemeral ("explode") policy forces on what we send, as the official client
//! (`chat/utils.EphemeralLifetimeFromConv`, `chat/sender.go: Prepare`; the GUI's
//! `getEffectiveRetentionPolicy`, `retention-notice.tsx`, `set-explode-popup/hooks.tsx`).
//!
//! Policies come from the server, unsigned (`convRetention`, `teamRetention` in the inbox), as
//! in Go. They can only make what we send explode sooner: nothing here ever makes a message
//! less private than the user asked for.

use super::{MT_ATTACHMENT, MT_TEXT, TOPIC_CHAT, field, int};
use crate::ephemeral::{MAX_LIFETIME, MIN_LIFETIME};
use crate::msgpack::Value;

/// `MessageType_FLIP` (coin flips; we never send them, but Go's rule covers them).
const MT_FLIP: i64 = 17;

/// One retention policy (`RetentionPolicy` union; `typ` 0 NONE is read as retain).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Messages are kept (RETAIN, NONE).
    Retain,
    /// Messages are deleted this many seconds after they are sent (EXPIRE).
    Expire(u64),
    /// A channel follows its team's policy (INHERIT).
    Inherit,
    /// Messages explode after at most this many seconds (EPHEMERAL).
    Ephemeral(u64),
}

impl Policy {
    /// Parse `{typ, retain|expire|inherit|ephemeral: {...}}`; `None` if absent or not a policy
    /// we know (Go's `Typ()` error: then no lifetime is forced).
    pub fn from_value(v: &Value) -> Option<Policy> {
        if !matches!(v, Value::Map(_)) {
            return None;
        }
        let age = |k: &str| field(v, k).map(|c| int(c, "age").max(0) as u64);
        match int(v, "typ") {
            0 | 1 => Some(Policy::Retain),
            2 => age("expire").map(Policy::Expire),
            3 => Some(Policy::Inherit),
            4 => age("ephemeral").map(Policy::Ephemeral),
            _ => None,
        }
    }
}

/// What kind of conversation a notice is about (`teamType`: adhoc, small, big).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConvKind {
    /// An implicit-team chat.
    Adhoc,
    /// A team with only its #general channel.
    SmallTeam,
    /// A channel of a team with channels.
    BigTeam,
}

/// A conversation's retention: its own policy and its team's (each absent if the inbox has
/// none).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Retention {
    pub conv: Option<Policy>,
    pub team: Option<Policy>,
}

impl Retention {
    /// From an inbox `Conversation` (`convRetention`, `teamRetention`).
    pub fn from_conversation(c: &Value) -> Retention {
        Retention {
            conv: field(c, "convRetention").and_then(Policy::from_value),
            team: field(c, "teamRetention").and_then(Policy::from_value),
        }
    }

    /// The policy in effect (`EphemeralLifetimeFromConv`): the conversation's unless it is
    /// absent or inherits, then the team's (an inheriting team policy means none).
    pub fn effective(&self) -> Option<Policy> {
        match self.conv {
            Some(p) if p != Policy::Inherit => Some(p),
            _ => self.team.filter(|p| *p != Policy::Inherit),
        }
    }

    /// The exploding lifetime (seconds) the policy forces on new messages, if it is an
    /// ephemeral one; kept within what a message may live (30 s to 7 days).
    pub fn forced_lifetime(&self) -> Option<u64> {
        match self.effective()? {
            Policy::Ephemeral(age) => Some(age.clamp(MIN_LIFETIME, MAX_LIFETIME)),
            _ => None,
        }
    }

    /// The official notice at the top of the conversation (`makeRetentionNotice`), `None`
    /// when messages are kept.
    pub fn notice(&self, kind: ConvKind) -> Option<String> {
        // The GUI's defaults: a team channel inherits, anything else (and a team) retains.
        let team = self.team.unwrap_or(Policy::Retain);
        let conv = self.conv.unwrap_or(if kind == ConvKind::Adhoc {
            Policy::Retain
        } else {
            Policy::Inherit
        });
        let what = if kind == ConvKind::BigTeam {
            "channel"
        } else {
            "chat"
        };
        let explanation = match conv {
            Policy::Retain => return None,
            Policy::Expire(s) => format!("will auto-delete after {}.", title(s)),
            Policy::Ephemeral(s) => format!("will explode after {}.", title(s)),
            Policy::Inherit => {
                let (verb, s) = match team {
                    Policy::Ephemeral(s) => ("will explode", s),
                    Policy::Expire(s) => ("will auto-delete", s),
                    Policy::Retain | Policy::Inherit => return None,
                };
                let tail = if kind == ConvKind::SmallTeam {
                    "."
                } else {
                    ", the team default."
                };
                format!("{verb} after {}{tail}", title(s))
            }
        };
        Some(format!("Messages in this {what} {explanation}"))
    }

    /// A short description of the policy in effect, for listings: `None` when messages are
    /// kept.
    pub fn summary(&self) -> Option<String> {
        let inherited = !matches!(self.conv, Some(p) if p != Policy::Inherit);
        let from = if inherited && self.team.is_some() {
            " (team policy)"
        } else {
            ""
        };
        match self.effective()? {
            Policy::Ephemeral(s) => Some(format!("messages explode after {}{from}", title(s))),
            Policy::Expire(s) => Some(format!("messages expire after {}{from}", title(s))),
            Policy::Retain | Policy::Inherit => None,
        }
    }
}

/// The official names of policy ages (`baseRetentionPolicies` titles), else `N seconds`.
pub fn title(secs: u64) -> String {
    const DAY: u64 = 86_400;
    match secs {
        30 => "30 seconds".into(),
        300 => "5 minutes".into(),
        3600 => "60 minutes".into(),
        21_600 => "6 hours".into(),
        DAY => "24 hours".into(),
        s if s % DAY == 0 && [3, 7, 30, 90, 180, 365].contains(&(s / DAY)) => {
            format!("{} days", s / DAY)
        }
        s => format!("{s} seconds"),
    }
}

/// Whether a conversation of `topic_type` must follow an ephemeral policy
/// (`TopicType.EphemeralRequired`: chat conversations; not dev, KBFS or emoji ones).
pub fn required_for(topic_type: i64) -> bool {
    topic_type == TOPIC_CHAT
}

/// Whether a message of type `typ` takes its lifetime from the conversation
/// (`IsEphemeralNonSupersederType`: text, attachment, flip). Edits and reactions take their
/// target's instead, and other messages never explode.
pub fn applies_to(typ: i64) -> bool {
    matches!(typ, MT_TEXT | MT_ATTACHMENT | MT_FLIP)
}

/// The lifetime (seconds) a new message of type `typ` is sent with, given the one the user
/// asked for and the one the policy forces: the shorter of the two, so an explicit shorter
/// timer is kept and a longer one (or none) becomes the policy's (as the official GUI,
/// `explodingModeSeconds = min(explodingMode, policy)`; Go's sender fills in the policy when
/// none is set).
pub fn send_lifetime(typ: i64, requested: Option<u64>, forced: Option<u64>) -> Option<u64> {
    match (requested, forced.filter(|_| applies_to(typ))) {
        (Some(r), Some(f)) => Some(r.min(f)),
        (r, f) => r.or(f),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgpack::map;

    fn policy(typ: i64, case: Option<(&str, i64)>) -> Value {
        let mut kv = vec![("typ", Value::from(typ))];
        if let Some((k, age)) = case {
            kv.push((k, map([("age", Value::from(age))])));
        }
        map(kv)
    }

    #[test]
    fn parses_the_union() {
        let p = |v: &Value| Policy::from_value(v);
        assert_eq!(p(&policy(0, None)), Some(Policy::Retain));
        assert_eq!(p(&policy(1, None)), Some(Policy::Retain));
        assert_eq!(p(&policy(2, Some(("expire", 2_592_000)))), Some(Policy::Expire(2_592_000)));
        assert_eq!(p(&policy(3, None)), Some(Policy::Inherit));
        assert_eq!(p(&policy(4, Some(("ephemeral", 300)))), Some(Policy::Ephemeral(300)));
        // A case without its payload, an unknown type, or nothing at all: no policy.
        assert_eq!(p(&policy(4, None)), None);
        assert_eq!(p(&policy(2, Some(("ephemeral", 300)))), None);
        assert_eq!(p(&policy(9, None)), None);
        assert_eq!(p(&Value::Nil), None);
        let conv = map([
            ("convRetention", policy(3, None)),
            ("teamRetention", policy(4, Some(("ephemeral", 86_400)))),
        ]);
        assert_eq!(
            Retention::from_conversation(&conv),
            Retention { conv: Some(Policy::Inherit), team: Some(Policy::Ephemeral(86_400)) }
        );
        assert_eq!(Retention::from_conversation(&map([("x", Value::Nil)])), Retention::default());
    }

    #[test]
    fn effective_policy_conv_team_inherit() {
        let r = |conv, team| Retention { conv, team };
        use Policy::*;
        // Nothing set: retained.
        assert_eq!(r(None, None).effective(), None);
        assert_eq!(r(None, None).forced_lifetime(), None);
        // The team's policy applies when the channel has none or inherits.
        assert_eq!(r(None, Some(Ephemeral(300))).effective(), Some(Ephemeral(300)));
        assert_eq!(r(Some(Inherit), Some(Ephemeral(300))).forced_lifetime(), Some(300));
        assert_eq!(r(Some(Inherit), Some(Expire(86_400))).effective(), Some(Expire(86_400)));
        assert_eq!(r(Some(Inherit), None).effective(), None);
        assert_eq!(r(Some(Inherit), Some(Inherit)).effective(), None);
        // The channel's own policy wins over the team's, in both directions.
        assert_eq!(r(Some(Ephemeral(30)), Some(Ephemeral(86_400))).forced_lifetime(), Some(30));
        assert_eq!(r(Some(Retain), Some(Ephemeral(300))).forced_lifetime(), None);
        assert_eq!(r(Some(Expire(3600)), Some(Ephemeral(300))).forced_lifetime(), None);
        assert_eq!(r(Some(Ephemeral(3600)), Some(Retain)).forced_lifetime(), Some(3600));
        // Expiring is not exploding.
        assert_eq!(r(Some(Expire(3600)), None).forced_lifetime(), None);
        // Kept within what a message may live.
        assert_eq!(r(Some(Ephemeral(5)), None).forced_lifetime(), Some(30));
        assert_eq!(r(Some(Ephemeral(30 * 86_400)), None).forced_lifetime(), Some(7 * 86_400));
    }

    #[test]
    fn sender_clamping() {
        // Texts, attachments and flips: an explicit shorter timer is kept, a longer one or
        // none becomes the policy's.
        for typ in [MT_TEXT, MT_ATTACHMENT, MT_FLIP] {
            assert_eq!(send_lifetime(typ, Some(30), Some(3600)), Some(30));
            assert_eq!(send_lifetime(typ, Some(86_400), Some(3600)), Some(3600));
            assert_eq!(send_lifetime(typ, None, Some(3600)), Some(3600));
            assert_eq!(send_lifetime(typ, Some(300), None), Some(300));
            assert_eq!(send_lifetime(typ, None, None), None);
        }
        // Edits and reactions follow their target; other messages never explode.
        for typ in [super::super::MT_EDIT, super::super::MT_REACTION, super::super::MT_JOIN] {
            assert_eq!(send_lifetime(typ, None, Some(3600)), None);
            assert_eq!(send_lifetime(typ, Some(20), Some(3600)), Some(20));
        }
        assert!(required_for(TOPIC_CHAT));
        assert!(!required_for(super::super::TOPIC_DEV));
    }

    #[test]
    fn official_wording() {
        use ConvKind::*;
        use Policy::*;
        let r = |conv, team| Retention { conv, team };
        assert_eq!(r(None, None).notice(BigTeam), None);
        assert_eq!(r(Some(Retain), Some(Ephemeral(300))).notice(BigTeam), None);
        assert_eq!(
            r(Some(Ephemeral(86_400)), None).notice(BigTeam).unwrap(),
            "Messages in this channel will explode after 24 hours."
        );
        assert_eq!(
            r(Some(Expire(30 * 86_400)), None).notice(Adhoc).unwrap(),
            "Messages in this chat will auto-delete after 30 days."
        );
        assert_eq!(
            r(None, Some(Ephemeral(300))).notice(BigTeam).unwrap(),
            "Messages in this channel will explode after 5 minutes, the team default."
        );
        assert_eq!(
            r(Some(Inherit), Some(Expire(7 * 86_400))).notice(SmallTeam).unwrap(),
            "Messages in this chat will auto-delete after 7 days."
        );
        assert_eq!(r(None, Some(Ephemeral(3600))).notice(Adhoc), None);
        assert_eq!(title(1234), "1234 seconds");
        assert_eq!(title(3600), "60 minutes");
        assert_eq!(
            r(None, Some(Ephemeral(3600))).summary().unwrap(),
            "messages explode after 60 minutes (team policy)"
        );
        assert_eq!(
            r(Some(Expire(90 * 86_400)), Some(Ephemeral(30))).summary().unwrap(),
            "messages expire after 90 days"
        );
        assert_eq!(r(Some(Retain), None).summary(), None);
    }
}
