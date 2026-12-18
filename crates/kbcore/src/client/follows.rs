//! Read-only profile follow information. These are server display data, as in the
//! official client's UserCard and ServertrustTrackerSyncer, not identity verification.
//! Sources: go/libkb/{user_card,sync_trackers}.go in keybase/client.

use super::*;
use crate::impteam::Directory;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FollowDirection {
    Followers,
    Following,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FollowCounts {
    pub followers: u32,
    pub following: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowUser {
    pub username: String,
    pub full_name: String,
}

async fn counts(api: &Api, uid: &str) -> Result<FollowCounts> {
    let response = api
        .get_json("user/card", &[("uid", uid)], Auth::Required, &[SC_OK])
        .await?;
    let number = |name: &str| {
        response["follow_summary"][name]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| client_err("The server returned invalid profile follow counts."))
    };
    Ok(FollowCounts {
        followers: number("followers")?,
        following: number("following")?,
    })
}

async fn list(
    api: &Api,
    uid: &str,
    caller: &str,
    direction: FollowDirection,
) -> Result<Vec<FollowUser>> {
    // The official API's `reverse` means following, not followers.
    let reverse = if direction == FollowDirection::Following {
        "1"
    } else {
        "0"
    };
    let response = api
        .get_json(
            "user/list_followers_for_display",
            &[
                ("uid", uid),
                ("reverse", reverse),
                ("autoCamel", "1"),
                ("caller_uid", caller),
            ],
            Auth::None,
            &[SC_OK],
        )
        .await?;
    let entries = response["users"]
        .as_array()
        .ok_or_else(|| client_err("The server returned an invalid profile follow list."))?;
    let mut users = BTreeMap::new();
    for entry in entries {
        let username = entry["username"]
            .as_str()
            .filter(|name| crate::signup::check_username(name).is_ok())
            .ok_or_else(|| client_err("The server returned an invalid profile username."))?
            .to_ascii_lowercase();
        let full_name = entry["fullName"].as_str().unwrap_or_default().to_owned();
        users.entry(username.clone()).or_insert(FollowUser {
            username,
            full_name,
        });
    }
    Ok(users.into_values().collect())
}

impl Client {
    pub async fn follow_counts(&self, username: &str) -> Result<FollowCounts> {
        let online = self.online().await?;
        online
            .guard(timed("profile follow counts", async {
                let user = online.fresh(username).await?;
                counts(&online.api, &user.uid).await
            }))
            .await
    }

    pub async fn follow_list(
        &self,
        username: &str,
        direction: FollowDirection,
    ) -> Result<Vec<FollowUser>> {
        let online = self.online().await?;
        online
            .guard(timed("profile follow list", async {
                let user = online.fresh(username).await?;
                list(&online.api, &user.uid, &online.me().user.uid, direction).await
            }))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn follow_counts_read_the_card_summary_and_reject_missing_or_negative_counts() {
        let (api, server) = crate::test_http::serve(vec![
            json!({"status":{"code":0},"follow_summary":{"followers":7,"following":11}}),
            json!({"status":{"code":0},"follow_summary":{"followers":-1,"following":11}}),
            json!({"status":{"code":0},"follow_summary":{"followers":7}}),
        ])
        .await;
        assert_eq!(
            counts(&api, "target_uid").await.unwrap(),
            FollowCounts {
                followers: 7,
                following: 11
            }
        );
        assert!(counts(&api, "target_uid").await.is_err());
        assert!(counts(&api, "target_uid").await.is_err());
        let requests = server.await.unwrap();
        assert!(requests.iter().all(|request| request.method == "GET"
            && request.target.ends_with("/user/card.json?uid=target_uid")));
    }

    #[tokio::test]
    async fn following_and_followers_use_the_official_direction_and_sorted_normalized_display_rows()
    {
        let response = json!({"status":{"code":0},"users":[
            {"username":"Bob","fullName":"Bob Builder"},
            {"username":"alice","fullName":"Alice"}, {"username":"BOB","fullName":"duplicate"},
        ]});
        let (api, server) = crate::test_http::serve(vec![response.clone(), response]).await;
        let users = list(&api, "target", "caller", FollowDirection::Followers)
            .await
            .unwrap();
        assert_eq!(
            users
                .iter()
                .map(|user| user.username.as_str())
                .collect::<Vec<_>>(),
            ["alice", "bob"]
        );
        assert_eq!(users[1].full_name, "Bob Builder");
        list(&api, "target", "caller", FollowDirection::Following)
            .await
            .unwrap();
        let requests = server.await.unwrap();
        assert!(
            requests[0]
                .target
                .ends_with("uid=target&reverse=0&autoCamel=1&caller_uid=caller")
        );
        assert!(
            requests[1]
                .target
                .ends_with("uid=target&reverse=1&autoCamel=1&caller_uid=caller")
        );
        assert!(requests.iter().all(|request| request.method == "GET"));
    }

    #[tokio::test]
    async fn malformed_follow_lists_are_errors_instead_of_empty_or_actionable_bad_names() {
        let (api, server) = crate::test_http::serve(vec![
            json!({"status":{"code":0}}),
            json!({"status":{"code":0},"users":[{"username":"https://invalid.example"}]}),
        ])
        .await;
        for _ in 0..2 {
            assert!(
                list(&api, "target", "caller", FollowDirection::Followers)
                    .await
                    .is_err()
            );
        }
        server.await.unwrap();
    }
}
