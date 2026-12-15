//! System messages (`MessageSystem`) as text, in Go's wording (`chat1.MessageSystem.String`,
//! `protocol/chat1/extras.go`), which the official clients show in snippets and the CLI.

use super::{field, int, list, string};
use crate::msgpack::Value;

/// What a system message says.
pub(super) fn text(sys: &Value) -> String {
    let case = |k: &str| field(sys, k).cloned().unwrap_or(Value::Nil);
    let s = string;
    let out = match int(sys, "systemType") {
        0 => {
            let a = case("addedtoteam");
            let mut out = format!("Added @{} to the team", s(&a, "addee"));
            if let Some(r) = role(int(&a, "role")) {
                out += &format!(" as {}", with_determiner(r));
            }
            out
        }
        1 => {
            let a = case("inviteaddedtoteam");
            let role = role(int(&a, "role"))
                .map(|r| format!(" as {}", with_determiner(r)))
                .unwrap_or_default();
            format!(
                "Added @{} to the team (invited by @{}{role})",
                s(&a, "invitee"),
                s(&a, "inviter")
            )
        }
        2 => format!(
            "{} is now a 'big' team with multiple channels",
            s(&case("complexteam"), "team")
        ),
        3 => {
            let c = case("createteam");
            format!("@{} created the team {}", s(&c, "creator"), s(&c, "team"))
        }
        4 => {
            let g = case("gitpush");
            match int(&g, "pushType") {
                1 => format!(
                    "git @{} created the repo {}",
                    s(&g, "pusher"),
                    s(&g, "repoName")
                ),
                3 => format!(
                    "git @{} changed the name of the repo {} to {}",
                    s(&g, "pusher"),
                    s(&g, "previousRepoName"),
                    s(&g, "repoName")
                ),
                _ => {
                    let refs = list(&g, "refs");
                    let total: usize = refs.iter().map(|r| list(r, "commits").len()).sum();
                    let names: Vec<String> = refs.iter().map(|r| s(r, "refName")).collect();
                    format!(
                        "git ({}) @{} pushed {total} commits to {}",
                        s(&g, "repoName"),
                        s(&g, "pusher"),
                        names.join(", ")
                    )
                }
            }
        }
        5 => format!("@{} changed team avatar", s(&case("changeavatar"), "user")),
        6 => change_retention(&case("changeretention")),
        7 => {
            let names: Vec<String> = list(&case("bulkaddtoconv"), "usernames")
                .iter()
                .map(|v| v.as_str().unwrap_or_default().to_string())
                .collect();
            match names.as_slice() {
                [] => String::new(),
                [a] => format!("Added {a} to the conversation"),
                [a, b] => format!("Added {a} and {b} to the conversation"),
                [a, rest @ ..] => {
                    format!("Added {a} and {} others to the conversation", rest.len())
                }
            }
        }
        8 => {
            let r = case("sbsresolve");
            let (prover, who) = (s(&r, "prover"), s(&r, "assertionUsername"));
            match s(&r, "assertionService").as_str() {
                "phone" => format!(
                    "@{prover} verified their phone number {who} and joined the conversation"
                ),
                "email" => format!(
                    "@{prover} verified their email address {who} and joined the conversation"
                ),
                service => format!(
                    "@{prover} proved they are {who} on {service} and joined the conversation"
                ),
            }
        }
        9 => {
            let c = case("newchannel");
            let n = list(&c, "convIDs").len();
            if n > 1 {
                format!(
                    "@{} created #{} and {} other new channels",
                    s(&c, "creator"),
                    s(&c, "nameAtCreation"),
                    n - 1
                )
            } else {
                format!(
                    "@{} created a new channel #{}",
                    s(&c, "creator"),
                    s(&c, "nameAtCreation")
                )
            }
        }
        _ => String::new(),
    };
    if out.is_empty() {
        "system message".into()
    } else {
        out
    }
}

/// `TeamRole.HumanString` (`None` for `NONE` and unknown roles).
fn role(r: i64) -> Option<&'static str> {
    Some(match r {
        1 => "reader",
        2 => "writer",
        3 => "admin",
        4 => "owner",
        5 => "bot",
        6 => "restricted bot",
        _ => return None,
    })
}

/// `withDeterminer`: "a"/"an" by the first letter.
fn with_determiner(s: &str) -> String {
    match s.chars().next() {
        Some('a' | 'e' | 'i' | 'o' | 'u') => format!("an {s}"),
        _ => format!("a {s}"),
    }
}

/// `MessageSystemChangeRetention.String`.
fn change_retention(c: &Value) -> String {
    let applies = match int(c, "membersType") {
        1 if field(c, "isTeam").and_then(Value::as_bool) == Some(true) => "team",
        1 => "channel",
        _ => "conversation",
    };
    let inherit = if field(c, "isInherit").and_then(Value::as_bool) == Some(true) {
        " to inherit from the team policy"
    } else {
        ""
    };
    format!(
        "{} changed the {applies} retention policy{inherit}. {}",
        string(c, "user"),
        retention_summary(&field(c, "policy").cloned().unwrap_or(Value::Nil))
    )
}

/// `RetentionPolicy.HumanSummary`.
fn retention_summary(p: &Value) -> String {
    let age = |k: &str| int(&field(p, k).cloned().unwrap_or(Value::Nil), "age");
    let summary = match int(p, "typ") {
        0 | 1 => "be retained indefinitely".to_string(),
        2 => humanize(age("expire")).map_or(String::new(), |d| format!("expire after {d}")),
        4 => humanize(age("ephemeral"))
            .map_or(String::new(), |d| format!("explode after {d} by default")),
        _ => String::new(),
    };
    if summary.is_empty() {
        summary
    } else {
        format!("Messages will {summary}")
    }
}

/// `humanizeDuration` over whole seconds: the largest unit with a count of at least one,
/// rounded (`%.0f`), plural when the truncated count is above one.
fn humanize(secs: i64) -> Option<String> {
    let secs = secs as f64;
    let (value, unit) = [
        (86_400.0, "day"),
        (3_600.0, "hour"),
        (60.0, "minute"),
        (1.0, "second"),
    ]
    .into_iter()
    .map(|(per, unit)| (secs / per, unit))
    .find(|(v, _)| *v >= 1.0)?;
    let plural = if value as i64 > 1 { "s" } else { "" };
    Some(format!("{} {unit}{plural}", go_round(value)))
}

/// `%.0f`: round half to even.
fn go_round(v: f64) -> i64 {
    let r = v.round();
    if (v - v.trunc()).abs() == 0.5 && (r as i64) % 2 != 0 {
        (r - v.signum()) as i64
    } else {
        r as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgpack::map;

    fn sys(typ: i64, key: &str, body: Value) -> Value {
        map([("systemType", Value::from(typ)), (key, body)])
    }
    fn strs(v: &[&str]) -> Value {
        Value::Array(v.iter().map(|s| Value::from(*s)).collect())
    }

    #[test]
    fn wording() {
        let cases = [
            (
                sys(
                    0,
                    "addedtoteam",
                    map([
                        ("addee", Value::from("bob")),
                        ("adder", "al".into()),
                        ("role", 3.into()),
                    ]),
                ),
                "Added @bob to the team as an admin",
            ),
            (
                sys(0, "addedtoteam", map([("addee", Value::from("bob"))])),
                "Added @bob to the team",
            ),
            (
                sys(
                    1,
                    "inviteaddedtoteam",
                    map([
                        ("invitee", Value::from("bob")),
                        ("inviter", "al".into()),
                        ("role", 6.into()),
                    ]),
                ),
                "Added @bob to the team (invited by @al as a restricted bot)",
            ),
            (
                sys(2, "complexteam", map([("team", Value::from("acme"))])),
                "acme is now a 'big' team with multiple channels",
            ),
            (
                sys(
                    3,
                    "createteam",
                    map([("team", Value::from("acme")), ("creator", "al".into())]),
                ),
                "@al created the team acme",
            ),
            (
                sys(
                    4,
                    "gitpush",
                    map([
                        ("pusher", Value::from("al")),
                        ("repoName", "r".into()),
                        (
                            "refs",
                            Value::Array(vec![
                                map([
                                    ("refName", Value::from("refs/heads/main")),
                                    ("commits", Value::Array(vec![Value::Nil, Value::Nil])),
                                ]),
                                map([
                                    ("refName", Value::from("refs/heads/x")),
                                    ("commits", Value::Array(vec![Value::Nil])),
                                ]),
                            ]),
                        ),
                    ]),
                ),
                "git (r) @al pushed 3 commits to refs/heads/main, refs/heads/x",
            ),
            (
                sys(
                    4,
                    "gitpush",
                    map([
                        ("pusher", Value::from("al")),
                        ("repoName", "r".into()),
                        ("pushType", 1.into()),
                    ]),
                ),
                "git @al created the repo r",
            ),
            (
                sys(
                    4,
                    "gitpush",
                    map([
                        ("pusher", Value::from("al")),
                        ("repoName", "r2".into()),
                        ("previousRepoName", "r".into()),
                        ("pushType", 3.into()),
                    ]),
                ),
                "git @al changed the name of the repo r to r2",
            ),
            (
                sys(5, "changeavatar", map([("user", Value::from("al"))])),
                "@al changed team avatar",
            ),
            (
                sys(
                    6,
                    "changeretention",
                    map([
                        ("user", Value::from("al")),
                        ("membersType", 1.into()),
                        ("isTeam", true.into()),
                        (
                            "policy",
                            map([
                                ("typ", Value::from(2)),
                                ("expire", map([("age", Value::from(30 * 86_400))])),
                            ]),
                        ),
                    ]),
                ),
                "al changed the team retention policy. Messages will expire after 30 days",
            ),
            (
                sys(
                    6,
                    "changeretention",
                    map([
                        ("user", Value::from("al")),
                        ("membersType", 1.into()),
                        ("isInherit", true.into()),
                        (
                            "policy",
                            map([
                                ("typ", Value::from(4)),
                                ("ephemeral", map([("age", Value::from(3600))])),
                            ]),
                        ),
                    ]),
                ),
                "al changed the channel retention policy to inherit from the team policy. \
                 Messages will explode after 1 hour by default",
            ),
            (
                sys(
                    6,
                    "changeretention",
                    map([
                        ("user", Value::from("al")),
                        ("membersType", 2.into()),
                        ("policy", map([("typ", Value::from(1))])),
                    ]),
                ),
                "al changed the conversation retention policy. Messages will be retained \
                 indefinitely",
            ),
            (
                sys(7, "bulkaddtoconv", map([("usernames", strs(&["a"]))])),
                "Added a to the conversation",
            ),
            (
                sys(7, "bulkaddtoconv", map([("usernames", strs(&["a", "b"]))])),
                "Added a and b to the conversation",
            ),
            (
                sys(
                    7,
                    "bulkaddtoconv",
                    map([("usernames", strs(&["a", "b", "c"]))]),
                ),
                "Added a and 2 others to the conversation",
            ),
            (
                sys(
                    8,
                    "sbsresolve",
                    map([
                        ("prover", Value::from("bob")),
                        ("assertionUsername", "bobby".into()),
                        ("assertionService", "github".into()),
                    ]),
                ),
                "@bob proved they are bobby on github and joined the conversation",
            ),
            (
                sys(
                    8,
                    "sbsresolve",
                    map([
                        ("prover", Value::from("bob")),
                        ("assertionUsername", "b@x.io".into()),
                        ("assertionService", "email".into()),
                    ]),
                ),
                "@bob verified their email address b@x.io and joined the conversation",
            ),
            (
                sys(
                    9,
                    "newchannel",
                    map([
                        ("creator", Value::from("al")),
                        ("nameAtCreation", "dev".into()),
                    ]),
                ),
                "@al created a new channel #dev",
            ),
            (
                sys(
                    9,
                    "newchannel",
                    map([
                        ("creator", Value::from("al")),
                        ("nameAtCreation", "dev".into()),
                        (
                            "convIDs",
                            Value::Array(vec![Value::Nil, Value::Nil, Value::Nil]),
                        ),
                    ]),
                ),
                "@al created #dev and 2 other new channels",
            ),
            (map([("systemType", Value::from(42))]), "system message"),
        ];
        for (v, want) in cases {
            assert_eq!(text(&v), want);
        }
    }

    #[test]
    fn durations() {
        assert_eq!(humanize(0), None);
        assert_eq!(humanize(30).as_deref(), Some("30 seconds"));
        assert_eq!(humanize(60).as_deref(), Some("1 minute"));
        assert_eq!(humanize(90).as_deref(), Some("2 minute"));
        assert_eq!(humanize(7 * 86_400).as_deref(), Some("7 days"));
        assert_eq!(humanize(36 * 3600).as_deref(), Some("2 day"));
    }
}
