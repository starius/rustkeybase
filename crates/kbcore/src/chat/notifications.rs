//! Per-conversation notification settings, synchronized by the Keybase chat server.
//!
//! Wire format and GUI semantics: keybase/client
//! c0489b55f880fc64bf59108a996a359071d57b8b, go/protocol/chat1/{common,remote}.go,
//! go/chat/server.go (SetAppNotificationSettingsLocal), shared/constants/chat/meta.tsx.
//! Mute is a separate conversation status and is never changed by this module.

use super::{CHANNEL_MENTION_NONE, parse_mentions};
use crate::error::{Result, decode_err};
use crate::msgpack::{self, Value};
use crate::rpc::{CALL_TIMEOUT, Rpc};

/// One device category's notification preference.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NotificationMode {
    AnyActivity,
    Mentions,
    #[default]
    Never,
}

/// Server-owned settings from an inbox conversation's `notifications` field.
/// Missing settings mean Never, matching the official GUI's `parseNotificationSettings`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChatNotifications {
    pub desktop: NotificationMode,
    pub mobile: NotificationMode,
    /// Honor @here, @channel and @everyone when a device is set to Mentions.
    pub channel_wide: bool,
}

impl ChatNotifications {
    pub fn from_value(v: &Value) -> Self {
        let settings = msgpack::get(v, "settings");
        let mode = |device| {
            let settings = settings.and_then(|s| numeric_key(s, device));
            let enabled = |kind| {
                settings
                    .and_then(|s| numeric_key(s, kind))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            };
            if enabled(0) {
                NotificationMode::AnyActivity
            } else if enabled(1) {
                NotificationMode::Mentions
            } else {
                NotificationMode::Never
            }
        };
        Self {
            desktop: mode(0),
            mobile: mode(1),
            channel_wide: msgpack::get(v, "channelWide")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    fn to_value(self) -> Value {
        let mode = |m| {
            Value::Map(vec![
                (0.into(), (m == NotificationMode::AnyActivity).into()),
                (1.into(), (m == NotificationMode::Mentions).into()),
            ])
        };
        msgpack::map([
            ("channelWide", self.channel_wide.into()),
            (
                "settings",
                Value::Map(vec![
                    (0.into(), mode(self.desktop)),
                    (1.into(), mode(self.mobile)),
                ]),
            ),
        ])
    }

    /// Apply desktop preferences to authenticated message text. Callers must also apply
    /// account privacy, mute, verification and unread rules. `verified_reply_to_me` requires
    /// an authenticated parent authored by us; unsigned push/header mention lists are not
    /// evidence of a mention. A local scheduled-send receipt may explicitly target us.
    pub fn allows_desktop(self, text: &str, username: &str, verified_reply_to_me: bool) -> bool {
        match self.desktop {
            NotificationMode::AnyActivity => true,
            NotificationMode::Never => false,
            NotificationMode::Mentions => {
                let (names, channel) = parse_mentions(text);
                verified_reply_to_me
                    || (!username.is_empty()
                        && names.iter().any(|n| n.eq_ignore_ascii_case(username)))
                    || (self.channel_wide && channel != CHANNEL_MENTION_NONE)
            }
        }
    }
}

fn numeric_key(v: &Value, n: i64) -> Option<&Value> {
    let text = n.to_string();
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_i64() == Some(n) || k.as_str() == Some(text.as_str()))
        .map(|(_, v)| v)
}

/// One explicit user change; both device maps include disabled kinds to replace prior
/// settings. No retries: a failed readback can be refreshed by the caller.
pub async fn set(rpc: &Rpc, conv_id: &[u8], settings: ChatNotifications) -> Result<()> {
    if conv_id.len() != 32 {
        return Err(decode_err(
            "notification settings require a 32-byte conversation id",
        ));
    }
    rpc.call(
        "chat.1.remote.setAppNotificationSettings",
        msgpack::map([
            ("convID", msgpack::bin(conv_id.to_vec())),
            ("settings", settings.to_value()),
        ]),
        CALL_TIMEOUT,
    )
    .await
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parse_server_settings_and_missing_defaults() {
        // keybase1.DeviceType: DESKTOP=0 MOBILE=1; chat1.NotificationKind: GENERIC=0 ATMENTION=1.
        let wire =
            hex::decode("82ab6368616e6e656c57696465c3a873657474696e677382008200c201c3018200c301c2")
                .unwrap();
        assert_eq!(
            ChatNotifications::from_value(&msgpack::decode(&wire).unwrap()),
            ChatNotifications {
                desktop: NotificationMode::Mentions,
                mobile: NotificationMode::AnyActivity,
                channel_wide: true
            }
        );
        for absent in [Value::Nil, msgpack::map(Vec::<(&str, Value)>::new())] {
            assert_eq!(
                ChatNotifications::from_value(&absent),
                ChatNotifications::default()
            );
        }
        // Generic wins if both kinds are enabled, as in the official GUI. Unknown keys
        // cannot turn notifications on; JSON string map keys are also accepted.
        let settings = msgpack::map([
            ("0", msgpack::map([("0", true.into()), ("1", true.into())])),
            ("9", msgpack::map([("0", true.into())])),
        ]);
        assert_eq!(
            ChatNotifications::from_value(&msgpack::map([("settings", settings)])),
            ChatNotifications {
                desktop: NotificationMode::AnyActivity,
                ..ChatNotifications::default()
            }
        );
    }

    #[test]
    fn all_modes_encode_both_explicit_booleans() {
        let modes = [
            NotificationMode::AnyActivity,
            NotificationMode::Mentions,
            NotificationMode::Never,
        ];
        for desktop in modes {
            for mobile in modes {
                for channel_wide in [false, true] {
                    let settings = ChatNotifications {
                        desktop,
                        mobile,
                        channel_wide,
                    };
                    assert_eq!(
                        ChatNotifications::from_value(&settings.to_value()),
                        settings
                    );
                    for (device, mode) in [(0, desktop), (1, mobile)] {
                        let wire = settings.to_value();
                        let map =
                            numeric_key(msgpack::get(&wire, "settings").unwrap(), device).unwrap();
                        assert_eq!(map.as_map().unwrap().len(), 2);
                        assert_eq!(
                            numeric_key(map, 0).and_then(Value::as_bool),
                            Some(mode == NotificationMode::AnyActivity)
                        );
                        assert_eq!(
                            numeric_key(map, 1).and_then(Value::as_bool),
                            Some(mode == NotificationMode::Mentions)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn desktop_mentions_use_authenticated_text_and_reply() {
        let mut settings = ChatNotifications {
            desktop: NotificationMode::Mentions,
            ..ChatNotifications::default()
        };
        assert!(settings.allows_desktop("Hi @ALICE!", "alice", false));
        assert!(!settings.allows_desktop(
            "alice@example.org `@alice` ```@alice``` @bob",
            "alice",
            false
        ));
        assert!(!settings.allows_desktop("@alice_other", "alice", false));
        assert!(settings.allows_desktop("reply", "alice", true));
        for mention in ["@here", "@channel", "@everyone"] {
            assert!(!settings.allows_desktop(mention, "alice", false));
            settings.channel_wide = true;
            assert!(settings.allows_desktop(mention, "alice", false));
            settings.channel_wide = false;
        }
        settings.desktop = NotificationMode::Never;
        assert!(!settings.allows_desktop("@alice @channel", "alice", true));
        settings.desktop = NotificationMode::AnyActivity;
        assert!(settings.allows_desktop("ordinary message", "alice", false));
    }

    #[tokio::test]
    async fn setter_sends_exact_remote_call_and_preserves_false_values() {
        let (rpc, mut server) = Rpc::test_connection();
        let task = tokio::spawn(async move {
            set(
                &rpc,
                &[7; 32],
                ChatNotifications {
                    desktop: NotificationMode::Never,
                    mobile: NotificationMode::Mentions,
                    channel_wide: false,
                },
            )
            .await
        });
        let prefix = server.read_u8().await.unwrap();
        let len = match prefix {
            n @ 0..=127 => n as usize,
            0xcc => server.read_u8().await.unwrap() as usize,
            0xcd => server.read_u16().await.unwrap() as usize,
            _ => panic!("unexpected frame size"),
        };
        let mut body = vec![0; len];
        server.read_exact(&mut body).await.unwrap();
        let frame = msgpack::decode(&body).unwrap();
        let a = frame.as_array().unwrap();
        assert_eq!(a[0].as_i64(), Some(0));
        assert_eq!(
            a[2].as_str(),
            Some("chat.1.remote.setAppNotificationSettings")
        );
        let arg = &a[3].as_array().unwrap()[0];
        assert_eq!(a[3].as_array().unwrap().len(), 1);
        assert_eq!(arg.as_map().unwrap().len(), 2);
        assert_eq!(
            msgpack::get(arg, "convID"),
            Some(&msgpack::bin(vec![7; 32]))
        );
        // Independent expected bytes: both GENERIC/ATMENTION are false for desktop,
        // only ATMENTION true for mobile. Integer enum keys must stay integers.
        let expected =
            hex::decode("82ab6368616e6e656c57696465c2a873657474696e677382008200c201c2018200c201c3")
                .unwrap();
        assert_eq!(
            msgpack::encode(msgpack::get(arg, "settings").unwrap()),
            expected
        );
        let response = msgpack::encode(&Value::Array(vec![
            1.into(),
            a[1].clone(),
            Value::Nil,
            Value::Nil,
        ]));
        let mut framed = msgpack::encode(&Value::from(response.len() as u64));
        framed.extend(response);
        server.write_all(&framed).await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn setter_rejects_malformed_conversation_before_rpc() {
        let (rpc, _server) = Rpc::test_connection();
        assert!(
            set(&rpc, &[7; 31], ChatNotifications::default())
                .await
                .is_err()
        );
    }
}
