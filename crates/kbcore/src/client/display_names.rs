//! Small, read-only batches of self-reported public names for chat mention suggestions.
//! These are display metadata, not signed identities. No proof sites are contacted.
//! API: https://keybase.io/docs/api/1.0/call/user/lookup

use super::*;
use std::collections::{BTreeMap, BTreeSet};

const MAX_NAMES: usize = 32;

fn requested(names: &[String]) -> Result<BTreeSet<String>> {
    if names.len() > MAX_NAMES {
        return Err(client_err("Too many names in one display-name request."));
    }
    names.iter().map(|name| {
        crate::signup::check_username(name).map_err(|_| client_err("Invalid display-name username."))?;
        Ok(name.to_ascii_lowercase())
    }).collect()
}

fn parse(response: &serde_json::Value, names: &BTreeSet<String>) -> Result<Vec<(String, String)>> {
    let people = response["them"].as_array().ok_or_else(|| client_err("Invalid display-name response."))?;
    let mut result = BTreeMap::new();
    for person in people {
        if person.is_null() { continue; }
        let username = person["basics"]["username"].as_str().ok_or_else(|| client_err("Invalid display-name username."))?.to_ascii_lowercase();
        if !names.contains(&username) { return Err(client_err("Unexpected display-name username.")); }
        let profile = &person["profile"];
        if !profile.is_null() && !profile.is_object() { return Err(client_err("Invalid public profile.")); }
        let name = match profile.get("full_name") {
            None | Some(serde_json::Value::Null) => String::new(),
            Some(serde_json::Value::String(value)) => value.split_whitespace().collect::<Vec<_>>().join(" ")
                .chars().filter(|c| !c.is_control()).take(256).collect(),
            _ => return Err(client_err("Invalid public real name.")),
        };
        result.entry(username).or_insert(name);
    }
    Ok(result.into_iter().collect())
}

async fn load(api: &Api, names: &[String]) -> Result<Vec<(String, String)>> {
    let names = requested(names)?;
    if names.is_empty() { return Ok(Vec::new()); }
    let query = names.iter().cloned().collect::<Vec<_>>().join(",");
    let response = api.get_json("user/lookup", &[("usernames", query.as_str()), ("fields", "basics,profile")], Auth::None, &[SC_OK]).await?;
    parse(&response, &names)
}

impl Client {
    /// Self-reported public names for at most 32 specific usernames. Missing users and
    /// unset names remain absent/empty. Callers must never use these as identity proof.
    pub async fn user_display_names(&self, usernames: &[String]) -> Result<Vec<(String, String)>> {
        let online = self.online().await?;
        online.guard(timed("mention display names", load(&online.api, usernames))).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn lookup_batches_specific_names_and_uses_returned_names_instead_of_position() {
        let (api, server) = crate::test_http::serve(vec![json!({"status":{"code":0},"them":[
            {"basics":{"username":"BOB"},"profile":{"full_name":" Bob\n Builder "}},
            null,
            {"basics":{"username":"alice"},"profile":{"full_name":"Zoë 李"}}
        ]})]).await;
        let names = vec!["Bob".into(), "alice".into(), "bob".into(), "missing".into()];
        assert_eq!(load(&api, &names).await.unwrap(), [("alice".into(), "Zoë 李".into()), ("bob".into(), "Bob Builder".into())]);
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
        assert!(requests[0].target.ends_with("user/lookup.json?usernames=alice%2Cbob%2Cmissing&fields=basics%2Cprofile"));
    }

    #[test]
    fn malformed_or_unrequested_metadata_is_rejected_and_names_are_bounded() {
        let names = requested(&["alice".into()]).unwrap();
        assert!(parse(&json!({"them":null}), &names).is_err());
        assert!(parse(&json!({"them":[{"basics":{"username":"bob"},"profile":{"full_name":"Alice"}}]}), &names).is_err());
        assert!(parse(&json!({"them":[{"basics":{"username":"alice"},"profile":{"full_name":3}}]}), &names).is_err());
        let result = parse(&json!({"them":[{"basics":{"username":"alice"},"profile":{"full_name":"é".repeat(500)}}]}), &names).unwrap();
        assert_eq!(result[0].1.chars().count(), 256);
        assert!(requested(&["alice,bob".into()]).is_err());
        assert!(requested(&vec!["alice".into(); MAX_NAMES + 1]).is_err());
    }
}
