//! Own public real name. Keybase's ProfileEdit engine posts all three profile fields:
//! https://github.com/keybase/client/blob/master/go/engine/profile_edit.go
//! Read the current bio/location immediately before saving so this narrow control does
//! not erase fields it does not edit. Profile text is self-reported, not a signed identity.

use super::*;

/// A local input bound, not a claim about Keybase's server limit. Empty clears the name.
pub fn check_full_name(name: &str) -> Result<()> {
    if name.len() > 256 || name.chars().any(char::is_control) {
        return Err(client_err("Use a real name up to 256 UTF-8 bytes, without control characters."));
    }
    Ok(())
}

#[derive(Default)]
struct Fields {
    name: String,
    bio: String,
    location: String,
}

fn fields(response: &serde_json::Value, uid: &str) -> Result<Fields> {
    let them = &response["them"];
    let person = if let Some(people) = them.as_array() {
        if people.len() != 1 { return Err(client_err("The account profile response is incomplete.")) }
        &people[0]
    } else { them };
    if person["id"].as_str() != Some(uid) {
        return Err(client_err("The account profile response belongs to another account."));
    }
    let profile = &person["profile"];
    if profile.is_null() { return Ok(Fields::default()) }
    if !profile.is_object() { return Err(client_err("The account profile response is invalid.")) }
    let text = |key| match profile.get(key) {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(value)) => Ok(value.clone()),
        _ => Err(client_err("The account profile response is invalid.")),
    };
    Ok(Fields { name: text("full_name")?, bio: text("bio")?, location: text("location")? })
}

async fn load(api: &Api, uid: &str) -> Result<Fields> {
    let response = api.get_json("user/lookup", &[("uid", uid), ("fields", "basics,profile")], Auth::Required, &[SC_OK]).await?;
    fields(&response, uid)
}

async fn post(api: &Api, name: &str, previous: &Fields) -> Result<()> {
    api.post_form("profile-edit", &[("full_name", name), ("bio", &previous.bio), ("location", &previous.location)],
        Auth::Required, &[SC_OK]).await?;
    Ok(())
}

impl Client {
    /// Read this signed-in account's self-reported public real name.
    pub async fn own_full_name(&self) -> Result<String> {
        let online = self.online().await?;
        online.guard(timed("load real name", async {
            let me = online.me();
            Ok(load(&online.api, &me.user.uid).await?.name)
        })).await
    }

    /// Change only this signed-in account's real name, preserving its current bio/location.
    /// A successful post is the acknowledgement: a subsequent profile refresh cannot turn
    /// it into a failed save. Online/store guards cancel lock or own-device revocation.
    pub async fn set_full_name(&self, name: &str) -> Result<()> {
        check_full_name(name)?;
        let online = self.online().await?;
        online.guard(timed("save real name", async {
            let me = online.me();
            let previous = load(&online.api, &me.user.uid).await?;
            online.reload_me().await?;
            post(&online.api, name, &previous).await?;
            online.forget_identify(&me.user.username);
            Ok(())
        })).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn own_profile_fields_preserve_other_values_and_reject_wrong_accounts() {
        let response = json!({"them": [{"id": "own-uid", "profile": {
            "full_name": "Old Name", "bio": "Keep & preserve", "location": "Zürich"}}]});
        let f = fields(&response, "own-uid").unwrap();
        assert_eq!((f.name.as_str(), f.bio.as_str(), f.location.as_str()), ("Old Name", "Keep & preserve", "Zürich"));
        assert!(fields(&response, "another-uid").is_err());
        assert!(fields(&json!({"them": []}), "own-uid").is_err());
        assert!(fields(&json!({"them": {"id":"own-uid", "profile":{"bio":false}}}), "own-uid").is_err());
        assert!(check_full_name("").is_ok());
        assert!(check_full_name("Zoë 李").is_ok());
        assert!(check_full_name("two\nlines").is_err());
        assert!(check_full_name(&"x".repeat(257)).is_err());
    }

    #[tokio::test]
    async fn authenticated_form_updates_only_name_and_preserves_bio_and_location() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api::for_test(format!("http://{}/", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for body in [json!({"status":{"code":0},"them":{"id":"own-uid","profile":{"full_name":"Old","bio":"Keep & preserve","location":"Zürich"}}}), json!({"status":{"code":0}})] {
                let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await.unwrap().unwrap();
                let mut bytes = Vec::new();
                let end = loop {
                    let mut buf = [0; 1024];
                    let n = socket.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") { break at + 4; }
                    assert!(bytes.len() < 32 * 1024);
                };
                let length = String::from_utf8_lossy(&bytes[..end]).lines().find_map(|line|
                    line.to_ascii_lowercase().strip_prefix("content-length:").and_then(|n| n.trim().parse::<usize>().ok())).unwrap_or(0);
                while bytes.len() < end + length {
                    let mut buf = [0; 1024];
                    let n = socket.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&buf[..n]);
                }
                requests.push(String::from_utf8(bytes).unwrap());
                let body = body.to_string();
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
            requests
        });
        let previous = load(&api, "own-uid").await.unwrap();
        post(&api, "New & Name", &previous).await.unwrap();
        let requests = server.await.unwrap();
        assert!(requests[0].starts_with("GET /user/lookup.json?"));
        assert!(requests[1].starts_with("POST /profile-edit.json "));
        let lower = requests[1].to_ascii_lowercase();
        assert!(lower.contains("x-keybase-session: mock-token"));
        assert!(requests[1].ends_with("full_name=New+%26+Name&bio=Keep+%26+preserve&location=Z%C3%BCrich"));
    }
}
