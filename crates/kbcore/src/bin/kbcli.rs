//! Dev/test CLI for live end-to-end checks without the GUI.
//!
//!   kbcli login [--ephemeral]   username/paper key from KB_USER / KB_PAPERKEY, else stdin (two lines)
//!   kbcli provision <name>      provision this computer as device <name> with the paper key, keeping
//!                               its keys in the vault KB_VAULT (created if missing; password from
//!                               KB_VAULT_PASSWORD or a prompt). The paper phrase is not stored.
//!   kbcli provision-device <name> [computer|phone]
//!                               provision this computer as device <name> from another device of
//!                               the account (kex2): prints this computer's secret phrase (and its
//!                               QR code) for the other device, or takes the phrase the other
//!                               device shows on stdin. Keys go to the vault KB_VAULT as above.
//!
//! Public conversations are only selected with `kbcli --public <command> ...` (a global option
//! before the command; later arguments, such as message text, are kept verbatim): without
//! it a name or id prefix matches only private conversations, with it only public ones, so
//! private text is never posted with the public (all-zero) key by a name collision. A name or
//! prefix that matches more than one conversation is refused.
//!
//! With KB_VAULT set, every command acts as the vault's device (or its paper key in paper-only
//! mode) instead of reading KB_USER / KB_PAPERKEY.
//!   kbcli signup                create a new account (KB_USER; KB_EMAIL optional; device name
//!                               KB_DEVICE_NAME, default as the official client) with this computer
//!                               as its first device, keys in the new vault KB_VAULT; run again on
//!                               the same vault to finish an interrupted sign-up
//!   kbcli paperkey              make a paper key for the vault's account (KB_VAULT) and print it
//!                               once on stdout (instructions on stderr); it is not stored
//!   kbcli user <name>           load and verify another user's sigchain
//!   kbcli team <name | a,b>     load and verify a team (implicit if it has a comma), derive its chat key
//!   kbcli inbox                 list chat conversations (verified names)
//!   kbcli read <conv> [n]       decrypt and verify the newest n messages (conv: id prefix or name)
//!   kbcli send <conv> <text> [outbox hex]  send a text message (same outbox id = retry); with
//!                               KB_VAULT as the app does (exploding if the conversation's
//!                               retention policy says so; without a vault that is refused)
//!   kbcli reply <conv> <id> <text>   reply to message <id>
//!   kbcli upload <conv> <path> [title]   upload a file (with a preview for images) and post it
//!   kbcli download <conv> <id> <out> [preview]  verify, decrypt and save attachment <id>
//!   kbcli edit <conv> <id> <text>    edit our message <id>
//!   kbcli delete <conv> <id>         delete our message <id> (with its edits and reactions)
//!   kbcli react <conv> <id> <:emoji:>  add our reaction, or remove it if already there
//!   kbcli older <conv> <id> [n]      page of n messages older than <id>, checked against newer
//!   kbcli typing <conv> on|off       send a typing indicator
//!   kbcli mark-read <conv>      mark everything read
//!   kbcli mark-unread <conv> <id>  mark unread from message <id> on (it becomes the first unread)
//!   kbcli watch                 print pushed messages (reconnects on its own)
//!   kbcli users <query>         search Keybase users (username, full name)
//!   kbcli newconv <a,b,...>     open the chat with these users, creating the implicit team
//!                               and/or the conversation if needed (we are always included)
//!   kbcli id <name>             identify: verify the sigchain, check proofs (with KB_VAULT also
//!                               against our follow statement), like `keybase id`
//!   kbcli follow <name>         identify, then sign and post a follow (track) statement
//!   kbcli unfollow <name>       sign and post an unfollow (untrack) statement
//!   kbcli devices               our devices (from our verified sigchain)
//!   kbcli add-device [computer|phone]
//!                               add a new device from this one (KB_VAULT; kex2 provisioner):
//!                               prints our secret phrase and QR code, or takes the new device's
//!                               phrase on stdin, then asks to confirm its name and type
//!                               (KB_CONFIRM=yes answers yes). Asks for the Keybase password
//!                               (KB_PASSWORD, no-echo prompt) if the vault has no current
//!                               key-storage secret; only that secret is kept.
//!   kbcli lks-recover           give a device signed in by an older rustkeybase (no key-storage
//!                               secret, so it cannot add devices) the secret: Keybase's copy for
//!                               the device's own key, else with a paper key (KB_PAPERKEY or a
//!                               no-echo prompt; used once, not stored). KB_VAULT.
//!   kbcli revoke <device>       revoke one of our devices (name or id; KB_VAULT), rotating the
//!                               per-user key; refuses the current device (log out and revoke it
//!                               from another device) and the last one
//!   kbcli raw <endpoint> [k=v]  authenticated GET, prints the JSON reply (dev aid)
//!
//! Teams and channels (KB_VAULT only: they run through the app's client, as the GUI does):
//!   kbcli team-info <team>                 members, roles and description
//!   kbcli team-rotate <team>              rotate the team key (writers and up)
//!   kbcli team-audit <team> [force]        run the team's Merkle and box audits now (S4)
//!   kbcli team-create <team>               create a team (and its #general channel)
//!   kbcli team-add <team> <user> <role>    add a member (owner, admin, writer, reader)
//!   kbcli team-rm <team> <user>            remove a member (rotates the team key)
//!   kbcli team-role <team> <user> <role>   change a member's role
//!   kbcli team-leave <team>                leave a team
//!   kbcli team-desc <team> <text>          set the team description ("" clears it)
//!   kbcli team-dismiss <team>              forget a change of ours that did not apply
//!   kbcli team-retry <team|team id>        rebuild our unconfirmed change (fresh boxes/lease)
//!   kbcli channels <team>                  list the team's channels (joined or not)
//!   kbcli channel-create <team> <name> [description]
//!   kbcli channel-join <team> <name>       join a channel
//!   kbcli channel-leave <team> <name>      leave a channel
//!   kbcli headline <conv> <text>           set a channel's description
//!   kbcli mute <conv> on|off               mute or unmute a conversation
//!   kbcli hide <conv> on|off               hide or unhide a conversation
//!   kbcli convs                            the app's inbox (with hidden/muted flags and the
//!                                          retention policy in effect)
//!   kbcli search <conv> <query>            search a conversation's history (verified pages;
//!                                          from:@user to:@user before:/after:YYYY-MM-DD text)
//!   kbcli search-all <query>               search every conversation (the message cache
//!                                          first, then the server), hits grouped per
//!                                          conversation, with the time of each phase
//!   kbcli history <conv> [pages]           open a conversation as the app does (newest page,
//!                                          then older pages; served from and stored in the
//!                                          message cache) and print what it took
//!   kbcli cache-status                     the encrypted message cache: on/off and its size
//!   kbcli cache-size <MiB>                 set the message cache's size cap (128 MiB-64 GiB)
//!   kbcli cache-clear                      delete the message cache (and its key)
//!   kbcli cache-on | cache-off             turn the message cache on, or off (deleting it)
//!   kbcli bot-commands <conv>              the bot commands advertised into a conversation
//!   kbcli say <conv> <text>                send as the app does (keyed for restricted bots
//!                                          when their settings ask for it; exploding if the
//!                                          retention policy makes messages explode)

use kbcore::api::Api;
use kbcore::attachments;
use kbcore::chat;
use kbcore::user::{self, UserRef};
use std::collections::HashMap;
use std::io::{BufRead, IsTerminal};
use std::process::ExitCode;
use zeroize::Zeroizing;

/// Read a value from env var `var`, else from stdin. With `secret`, a terminal gets no echo; every
/// copy of the value lives in zeroizing storage (piped input still works).
fn read_input(var: &str, prompt: &str, secret: bool) -> Result<Zeroizing<String>, String> {
    if let Ok(v) = std::env::var(var) {
        return Ok(Zeroizing::new(v));
    }
    let raw = if secret && std::io::stdin().is_terminal() {
        Zeroizing::new(
            rpassword::prompt_password(format!("{prompt}: ")).map_err(|e| e.to_string())?,
        )
    } else {
        eprint!("{prompt}: ");
        let mut s = Zeroizing::new(String::with_capacity(512));
        std::io::stdin()
            .lock()
            .read_line(&mut s)
            .map_err(|e| e.to_string())?;
        s
    };
    let mut out = Zeroizing::new(String::with_capacity(raw.len()));
    out.push_str(raw.trim());
    Ok(out)
}

fn print_user(u: &user::User) {
    println!("username:   {}", u.username);
    println!("uid:        {}", u.uid);
    println!(
        "eldest:     {}",
        u.eldest
            .as_ref()
            .map_or("(reset, no current subchain)".into(), |k| k.to_hex())
    );
    if let Some((seqno, id)) = &u.tail {
        println!("chain tail: seqno {seqno} {}", hex::encode(id));
    }
    for d in u.devices.values() {
        let keys: Vec<String> = u
            .kid_to_device
            .iter()
            .filter(|(_, id)| **id == d.id)
            .map(|(k, _)| {
                let state = if u.is_active_sibkey(k) || u.is_active_subkey(k) {
                    ""
                } else {
                    " (revoked)"
                };
                format!("{}…{state}", &k.to_hex()[..12])
            })
            .collect();
        println!(
            "device:     {} {:?} type={} status={} keys=[{}]",
            d.id,
            d.name,
            d.typ,
            d.status,
            keys.join(", ")
        );
    }
    match u.latest_puk() {
        Some(p) => println!(
            "PUK:        generation {} (sig {})",
            p.generation, p.sig_kid
        ),
        None => println!("PUK:        none"),
    }
}

/// The vault named by `KB_VAULT`, if set: its path and password.
fn vault_args() -> Result<Option<(std::path::PathBuf, Zeroizing<String>)>, String> {
    let Ok(path) = std::env::var("KB_VAULT") else {
        return Ok(None);
    };
    let pw = read_input("KB_VAULT_PASSWORD", "vault password", true)?;
    Ok(Some((path.into(), pw)))
}

async fn login() -> Result<kbcore::client::LoggedIn, String> {
    if let Some((path, pw)) = vault_args()? {
        let (v, st) = kbcore::vault::Vault::open(&path, &pw).map_err(|e| e.to_string())?;
        // Keep the vault to this process until it exits, as the app's client does.
        static HELD: std::sync::OnceLock<kbcore::vault::VaultLock> = std::sync::OnceLock::new();
        if let Some(l) = v.lock_handle() {
            let _ = HELD.set(l);
        }
        eprintln!(
            "vault: device {:?}{}, paper key stored: {}",
            st.device
                .as_ref()
                .map_or("(paper-only)", |d| d.name.as_str()),
            if st.device.as_ref().is_some_and(|d| d.pending) {
                " (pending)"
            } else {
                ""
            },
            if st.paper_phrase.expose().is_empty() {
                "no"
            } else {
                "yes"
            },
        );
        let merkle = std::sync::Arc::new(kbcore::merkle::Merkle::new(st.merkle.clone()));
        let pin = st
            .user_pins
            .get(&st.uid)
            .map(|k| kbcore::crypto::Kid::from_hex(k))
            .transpose()
            .map_err(|e| e.to_string())?;
        return match &st.device {
            Some(d) if !d.pending => {
                let keys = d.keys().map_err(|e| e.to_string())?;
                kbcore::client::login_device_with(&st.uid, &d.id, keys, merkle, pin.as_ref()).await
            }
            Some(_) => Err(kbcore::Error::Login(
                "provisioning is pending; start the app (or kbcli provision) to finish it".into(),
            )),
            None if st.paper_phrase.expose().is_empty() => Err(kbcore::Error::Login(
                "this vault holds no login; use kbcli provision".into(),
            )),
            None => {
                kbcore::client::login_paper_key_with(&st.username, st.paper_phrase.expose(), merkle)
                    .await
            }
        }
        .map_err(|e| e.to_string());
    }
    let username = read_input("KB_USER", "username", false)?;
    let phrase = read_input("KB_PAPERKEY", "paper key", true)?;
    kbcore::client::login_paper_key(&username, &phrase)
        .await
        .map_err(|e| e.to_string())
}

/// A logged-in chat session: authenticated RPC connection plus caches for verified users/teams.
struct Chat {
    li: kbcore::client::LoggedIn,
    rpc: kbcore::rpc::Rpc,
    users: HashMap<String, user::User>,
    teams: HashMap<String, kbcore::team::Team>,
}

impl Chat {
    async fn connect() -> Result<Chat, String> {
        let li = login().await?;
        let (rpc, _pushes) =
            kbcore::rpc::Rpc::connect(kbcore::rpc::CHAT_HOST, kbcore::rpc::CHAT_PORT)
                .await
                .map_err(|e| e.to_string())?;
        let session = li.api.session().ok_or("no session")?.clone();
        kbcore::chat::authenticate(&rpc, &session)
            .await
            .map_err(|e| e.to_string())?;
        rpc.ping().await.map_err(|e| e.to_string())?;
        let users = HashMap::from([(li.user.uid.clone(), li.user.clone())]);
        Ok(Chat {
            li,
            rpc,
            users,
            teams: HashMap::new(),
        })
    }

    async fn team(&mut self, conv: &chat::Conversation) -> Result<&kbcore::team::Team, String> {
        let id = hex::encode(&conv.tlfid);
        if !self.teams.contains_key(&id) {
            if !matches!(
                conv.members_type,
                chat::MEMBERS_TEAM | chat::MEMBERS_IMPTEAM
            ) {
                return Err(format!(
                    "unsupported conversation members type {}",
                    conv.members_type
                ));
            }
            let t = kbcore::team::load(
                &self.li.api,
                &self.li.merkle,
                &id,
                Some((&self.li.user, &self.li.puks)),
                &user::Direct {
                    api: &self.li.api,
                    merkle: &self.li.merkle,
                    pins: &Default::default(),
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            self.teams.insert(id.clone(), t);
        }
        Ok(&self.teams[&id])
    }

    async fn load_users(&mut self, uids: impl IntoIterator<Item = String>) {
        for uid in uids {
            if !self.users.contains_key(&uid)
                && let Ok(u) =
                    user::load_user(&self.li.api, &self.li.merkle, UserRef::Uid(&uid), None).await
            {
                self.users.insert(uid, u);
            }
        }
    }

    async fn unbox_all(
        &mut self,
        conv: &chat::Conversation,
        boxed: &[kbcore::msgpack::Value],
    ) -> Result<Vec<chat::Item>, String> {
        self.load_users(chat::sender_uids(boxed)).await;
        if !conv.public() {
            self.team(conv).await?;
        }
        // Zero keys only for public conversations (unbox re-checks the TLF id and signed header).
        let keys = if conv.public() {
            chat::Keys::Public
        } else {
            chat::Keys::Team(&self.teams[&hex::encode(&conv.tlfid)])
        };
        let mut items: Vec<_> = boxed
            .iter()
            .map(|b| chat::unbox(b, conv, &keys, &self.users))
            .collect();
        chat::check_thread(&mut items);
        Ok(items)
    }

    /// Verified conversation name: implicit team display name, or `team#channel`.
    async fn name(&mut self, conv: &chat::Conversation) -> String {
        let t = match self.team(conv).await {
            Ok(t) => t,
            Err(e) => return format!("{} (unverified: {e})", conv.tlf_name_hint()),
        };
        if t.implicit {
            return t
                .implicit_display_name()
                .unwrap_or_else(|e| format!("? ({e})"));
        }
        let name = t.name.clone();
        let meta: Vec<u64> = conv
            .summaries
            .iter()
            .filter(|s| s.typ == chat::MT_METADATA)
            .map(|s| s.msg_id)
            .collect();
        let boxed = chat::get_messages(&self.rpc, &conv.id, &meta)
            .await
            .unwrap_or_default();
        let topic = self
            .unbox_all(conv, &boxed)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|i| match i.msg.ok()?.body {
                chat::Body::Metadata { title } => Some(title),
                _ => None,
            })
            .next_back();
        format!("{name}#{}", topic.unwrap_or_else(|| "?".into()))
    }
}

impl Chat {
    /// The newest messages back to (at least) message `oldest`, unboxed and checked together.
    async fn history(
        &mut self,
        conv: &chat::Conversation,
        oldest: u64,
    ) -> Result<Vec<chat::Item>, String> {
        let (mut boxed, mut next) = (Vec::new(), None);
        for _ in 0..10 {
            let (page, n) = chat::get_thread(&self.rpc, &conv.id, 100, next.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            let done = page.is_empty()
                || page.iter().any(|b| {
                    kbcore::msgpack::get(b, "serverHeader")
                        .and_then(|h| kbcore::msgpack::get(h, "messageID"))
                        .and_then(|v| v.as_u64())
                        .is_some_and(|id| id <= oldest)
                });
            boxed.extend(page);
            match n {
                Some(n) if !done => next = Some(n),
                _ => break,
            }
        }
        self.unbox_all(conv, &boxed).await
    }

    /// Post `draft` (built from the verified history back to `target`) into `want`.
    async fn post(
        &mut self,
        want: &str,
        target: u64,
        make: impl FnOnce(&[chat::Item], &str) -> kbcore::Result<chat::Draft>,
    ) -> Result<(), String> {
        let conv = self.find(want).await?;
        let items = self.history(&conv, target).await?;
        let mut draft = make(&items, &self.li.user.uid).map_err(|e| e.to_string())?;
        let mut newest = items.clone();
        newest.sort_by_key(|i| std::cmp::Reverse(i.id));
        newest.truncate(50);
        let outbox = kbcore::crypto::random_bytes::<16>();
        let cx = chat::SendCtx {
            conv: &conv,
            team: self.teams.get(&hex::encode(&conv.tlfid)),
            me: &self.li.user,
            device_id: &self.li.device_id,
            signer: &self.li.keys.sig,
            users: &self.users,
            merkle: &self.li.merkle,
        };
        let src = user::Direct {
            api: &self.li.api,
            merkle: &self.li.merkle,
            pins: &Default::default(),
        };
        chat::resolve_mentions(&self.li.api, &cx, &src, &mut draft).await;
        let item = chat::send(&self.rpc, &self.li.api, &cx, &newest, &outbox, draft)
            .await
            .map_err(|e| e.to_string())?;
        let typ = item.msg.as_ref().map(|m| m.typ).unwrap_or(0);
        println!("posted message #{} (type {typ})", item.id);
        Ok(())
    }

    async fn find(&mut self, want: &str) -> Result<chat::Conversation, String> {
        let convs = chat::get_inbox(&self.rpc, &[])
            .await
            .map_err(|e| e.to_string())?;
        let mut found = vec![];
        for conv in convs {
            if conv.public() == public_wanted()
                && (conv.id_hex().starts_with(want) || self.name(&conv).await == want)
            {
                found.push(conv);
            }
        }
        single(found, want)
    }
}

/// One message as `read` prints it (with its explosion countdown, if exploding).
fn print_app_message(m: &kbcore::client::ChatMessage) {
    use kbcore::client::{MsgBody, Verification};
    let now = chat::now_ms();
    let text = match &m.body {
        MsgBody::Text(t) | MsgBody::Placeholder(t) => t.clone(),
        MsgBody::Attachment(a) => chat::attachment_text(&a.title, &a.filename),
        MsgBody::Deleted => "[deleted]".into(),
        MsgBody::Exploded { by: Some(by) } => format!("[EXPLODED BY {by}]"),
        MsgBody::Exploded { by: None } => "[EXPLODED]".into(),
    };
    let fuse = match m.explode {
        Some(_) if matches!(m.body, MsgBody::Exploded { .. }) => String::new(),
        Some(at) => format!(
            " (explodes in {})",
            kbcore::ephemeral::format_short(at - now)
        ),
        None => String::new(),
    };
    let mut notes = String::new();
    if m.edited {
        notes.push_str(" (edited)");
    }
    if let Some(r) = &m.reply_to {
        notes.push_str(&format!(" (reply to #{})", r.id));
    }
    if let Some(b) = &m.bot {
        notes.push_str(&format!(" [encrypted for @{b}]"));
    }
    let bot = if m.sender_is_bot { " (bot)" } else { "" };
    println!(
        "#{:<4} {} {}{bot} [{}]: {text}{fuse}{notes}",
        m.id,
        fmt_time(m.ts),
        m.sender,
        m.sender_device
    );
    for (emoji, who) in &m.reactions {
        println!("        {emoji} by {}", who.join(", "));
    }
    if let Verification::Warning(w) = &m.verification {
        println!("        warning: {w}");
    }
}

fn fmt_time(ms: i64) -> String {
    let s = ms / 1000;
    let (days, rem) = (s.div_euclid(86400), s.rem_euclid(86400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem / 60 % 60
    )
}

/// The app's client on the vault `KB_VAULT` (unlocked; the session starts on first use).
async fn app_client() -> Result<(kbcore::client::Client, String), String> {
    let (path, pw) =
        vault_args()?.ok_or("set KB_VAULT (team and channel commands use the vault's device)")?;
    let c = kbcore::client::Client::new(path);
    let a = c
        .unlock(&pw)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the vault holds no account")?;
    Ok((c, a.username))
}

/// A conversation of the app's inbox by id prefix or name (`a,b`, `team#channel`).
async fn app_conv(
    c: &kbcore::client::Client,
    want: &str,
) -> Result<kbcore::client::ConvSummary, String> {
    let convs = c.inbox().await.map_err(|e| e.to_string())?;
    let found = convs
        .into_iter()
        .filter(|s| {
            s.public == public_wanted()
                && (s.id.starts_with(want)
                    || match &s.channel {
                        Some(ch) => format!("{}#{ch}", s.name) == want,
                        None => s.name == want,
                    })
        })
        .collect();
    single(found, want)
}

/// A channel of `team` by name.
async fn app_channel(
    c: &kbcore::client::Client,
    team: &str,
    name: &str,
) -> Result<kbcore::client::ChannelInfo, String> {
    let name = name.trim_start_matches('#');
    c.channels(team)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|ch| ch.name == name)
        .ok_or_else(|| format!("{team} has no channel #{name}"))
}

/// " (explodes in 1h)" for a message we just sent, if it is exploding.
fn explodes_in(explode: Option<i64>) -> String {
    explode.map_or(String::new(), |at| {
        let left = at - kbcore::chat::now_ms();
        format!(" (explodes in {})", kbcore::ephemeral::format_short(left + 999))
    })
}

fn print_conv(s: &kbcore::client::ConvSummary) {
    let name = match &s.channel {
        Some(ch) => format!("{}#{ch}", s.name),
        None => s.name.clone(),
    };
    let mut flags = vec![];
    if s.muted {
        flags.push("muted");
    }
    if s.hidden {
        flags.push("hidden");
    }
    if s.left {
        flags.push("left");
    }
    if s.unread {
        flags.push("unread");
    }
    if s.public {
        flags.push("public");
    }
    let reset = s.reset.iter().map(|r| format!("reset:{r}")).collect::<Vec<_>>();
    flags.extend(reset.iter().map(String::as_str));
    println!(
        "{}  {name}  [{}]{}{}{}",
        &s.id[..16],
        flags.join(","),
        s.headline
            .as_ref()
            .map_or(String::new(), |h| format!("  headline: {h:?}")),
        s.retention
            .summary()
            .map_or(String::new(), |r| format!("  retention: {r}")),
        s.error
            .as_ref()
            .map_or(String::new(), |e| format!("  error: {e}")),
    );
}

/// Team, channel and conversation-setting commands (through the app's client).
async fn run_app(cmd: &str, args: &[String]) -> Result<(), String> {
    let e = |e: kbcore::Error| e.to_string();
    let arg = |i: usize, usage: &str| {
        args.get(i)
            .cloned()
            .ok_or_else(|| format!("usage: kbcli {usage}"))
    };
    let (c, me) = app_client().await?;
    match cmd {
        "team-info" => {
            let t = c.team_info(&arg(1, "team-info <team>")?).await.map_err(e)?;
            println!("team {} ({}), you are {}", t.name, t.id, t.my_role);
            println!("description: {:?}", t.description);
            if t.pending_change {
                println!(
                    "WARNING: a membership change of yours is not confirmed yet; sending is paused (wait, redo it, or team-retry)"
                );
            }
            if t.failed_change {
                println!(
                    "WARNING: a membership change of yours did not apply; sending is paused (redo it, or team-dismiss)"
                );
            }
            for m in &t.members {
                println!("  {:<16} {}", m.username, m.role);
            }
            if t.implicit_admin {
                println!("you are an implicit admin (an admin of a parent team)");
            }
            if let Some(w) = &t.audit_warning {
                println!("WARNING: {w}");
            }
            for sub in &t.subteams {
                println!("subteam: {sub}");
            }
        }
        "team-rotate" => {
            c.rotate_team_key(&arg(1, "team-rotate <team>")?)
                .await
                .map_err(e)?;
            println!("team key rotated");
        }
        "team-audit" => {
            let u = "team-audit <team> [force]";
            let force = args.get(2).is_some_and(|a| a == "force");
            let a = c.audit_team(&arg(1, u)?, force).await.map_err(e)?;
            if let Some(h) = &a.merkle {
                for x in &h.audits {
                    println!(
                        "merkle audit at root {}: chain to {} (hidden {}), max probe {}",
                        x.max_merkle_seqno, x.max_chain_seqno, x.max_hidden_seqno, x.max_merkle_probe
                    );
                }
                println!("{} post-probes recorded", h.post_probes.len());
            }
            if let Some(f) = &a.merkle_failure {
                println!("MERKLE AUDIT FAILED: {f}");
            }
            println!(
                "box audit: {} failed attempts, last {:?}",
                a.boxes.failed_attempts, a.boxes.last_error
            );
            if let Some(w) = a.warning() {
                println!("WARNING: {w}");
            }
        }
        "team-create" => {
            let s = c
                .create_team(&arg(1, "team-create <team>")?)
                .await
                .map_err(e)?;
            print!("created; ");
            print_conv(&s);
        }
        "team-add" => {
            let u = "team-add <team> <user> <role>";
            c.add_member(&arg(1, u)?, &arg(2, u)?, &arg(3, u)?)
                .await
                .map_err(e)?;
            println!("added");
        }
        "team-rm" => {
            let u = "team-rm <team> <user>";
            c.remove_member(&arg(1, u)?, &arg(2, u)?).await.map_err(e)?;
            println!("removed (team key rotated)");
        }
        "team-role" => {
            let u = "team-role <team> <user> <role>";
            c.set_role(&arg(1, u)?, &arg(2, u)?, &arg(3, u)?)
                .await
                .map_err(e)?;
            println!("role changed");
        }
        "team-leave" => {
            c.leave_team(&arg(1, "team-leave <team>")?)
                .await
                .map_err(e)?;
            println!("left");
        }
        "team-retry" => {
            c.retry_change(&arg(1, "team-retry <team>")?)
                .await
                .map_err(e)?;
            println!("retried");
        }
        "team-dismiss" => {
            c.dismiss_failed_change(&arg(1, "team-dismiss <team>")?)
                .await
                .map_err(e)?;
            println!("dismissed");
        }
        "team-desc" => {
            let u = "team-desc <team> <text>";
            c.set_team_description(&arg(1, u)?, &arg(2, u)?)
                .await
                .map_err(e)?;
            println!("description set");
        }
        "channels" => {
            for ch in c.channels(&arg(1, "channels <team>")?).await.map_err(e)? {
                println!(
                    "{}  #{:<20} {}  {:?}",
                    &ch.conv[..16],
                    ch.name,
                    if ch.joined { "joined" } else { "      " },
                    ch.headline
                );
            }
        }
        "channel-create" => {
            let u = "channel-create <team> <name> [description]";
            let desc = args.get(3).cloned().unwrap_or_default();
            let outcome = c
                .create_channel(&arg(1, u)?, &arg(2, u)?, &desc)
                .await
                .map_err(e)?;
            if let Some(summary) = outcome.conversation {
                print!("created; ");
                print_conv(&summary);
            } else {
                println!("created {}", outcome.id);
            }
            if let Some(warning) = outcome.warning { eprintln!("{warning}"); }
        }
        "channel-join" => {
            let u = "channel-join <team> <name>";
            let ch = app_channel(&c, &arg(1, u)?, &arg(2, u)?).await?;
            let s = c.join_channel(&ch.conv).await.map_err(e)?;
            print!("joined; ");
            print_conv(&s);
        }
        "channel-leave" => {
            let u = "channel-leave <team> <name>";
            let ch = app_channel(&c, &arg(1, u)?, &arg(2, u)?).await?;
            c.leave_conversation(&ch.conv).await.map_err(e)?;
            println!("left #{}", ch.name);
        }
        "headline" => {
            let u = "headline <conv> <text>";
            let s = app_conv(&c, &arg(1, u)?).await?;
            print_conv(&c.set_headline(&s.id, &arg(2, u)?).await.map_err(e)?);
        }
        "mute" | "hide" => {
            let u = format!("{cmd} <conv> on|off");
            let s = app_conv(&c, &arg(1, &u)?).await?;
            let on = arg(2, &u)? == "on";
            let s = if cmd == "mute" {
                c.set_muted(&s.id, on).await
            } else {
                c.set_hidden(&s.id, on).await
            };
            print_conv(&s.map_err(e)?);
        }
        "convs" => {
            for s in c.inbox().await.map_err(e)? {
                print_conv(&s);
            }
        }
        "history" => {
            let u = "history <conv> [pages]";
            let s = app_conv(&c, &arg(1, u)?).await?;
            let pages: usize = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(0);
            let t = std::time::Instant::now();
            let cached = c.thread_cached(&s.id).await.map_err(e)?;
            if let Some((m, _)) = &cached {
                println!("from the cache: {} messages in {:?}", m.len(), t.elapsed());
                for m in m.iter().rev().take(2).rev() {
                    let text = kbcore::search::searchable_text(&m.body).unwrap_or_default();
                    println!("  cached #{:<4} {}: {text}", m.id, m.sender);
                }
            }
            let t = std::time::Instant::now();
            let (msgs, mut cursor) = c.thread_page(&s.id).await.map_err(e)?;
            println!("newest page: {} messages in {:?}", msgs.len(), t.elapsed());
            let (mut n, t) = (msgs.len(), std::time::Instant::now());
            for _ in 0..pages {
                let Some(before) = cursor else { break };
                let (m, next) = c.older(&s.id, before).await.map_err(e)?;
                n += m.len();
                cursor = next;
            }
            if pages > 0 {
                println!(
                    "older pages: {} messages shown in {:?}{}",
                    n - msgs.len(),
                    t.elapsed(),
                    if cursor.is_none() { " (to the beginning)" } else { "" }
                );
            }
            for m in msgs.iter().rev().take(5).rev() {
                let text = kbcore::search::searchable_text(&m.body).unwrap_or_default();
                println!("#{:<4} {} {}: {text}", m.id, fmt_time(m.ts), m.sender);
            }
        }
        "cache-status" => {
            let st = c.cache_status().await.map_err(e)?;
            println!(
                "message cache: {}, {} bytes of {} KiB, {} conversations, {} messages",
                if st.enabled { "on" } else { "off" },
                st.bytes,
                st.cap >> 10,
                st.conversations,
                st.messages
            );
            if let Some(t) = st.full_since {
                println!("FULL since {} (older history is evicted to stay under the cap)", fmt_time(t));
            }
        }
        "cache-size" => {
            // `<n>K` (KiB) is for live tests (see RUSTKEYBASE_TEST_CACHE_MIN_KIB).
            let a = arg(1, "cache-size <MiB>")?;
            let bytes = match a.strip_suffix('K') {
                Some(k) => k.parse::<u64>().map(|k| k.saturating_mul(1 << 10)),
                None => a.parse::<u64>().map(|m| m.saturating_mul(1 << 20)),
            }
            .map_err(|_| "usage: kbcli cache-size <MiB>".to_string())?;
            c.set_cache_cap(bytes).await.map_err(e)?;
            println!("message cache size cap: {} KiB", bytes >> 10);
        }
        "cache-clear" => {
            c.clear_cache().await.map_err(e)?;
            println!("message cache deleted");
        }
        "cache-on" | "cache-off" => {
            c.set_cache_enabled(cmd == "cache-on").await.map_err(e)?;
            println!("message cache {}", if cmd == "cache-on" { "on" } else { "off (deleted)" });
        }
        "search" => {
            let u = "search <conv> <query>";
            let s = app_conv(&c, &arg(1, u)?).await?;
            let q = kbcore::search::Query::parse(&args[2..].join(" "), &me);
            if q.is_empty() {
                return Err(format!("usage: kbcli {u}"));
            }
            let stop = std::sync::atomic::AtomicBool::new(false);
            let progress = |p: &kbcore::search::Progress| {
                eprintln!(
                    "  … {} hits in {} messages{}",
                    p.hits,
                    p.scanned,
                    p.oldest
                        .map_or(String::new(), |o| format!(", back to {}", fmt_time(o)))
                );
            };
            let (hits, p) = kbcore::search::search_history(&c, &s.id, &q, 50, &stop, &progress)
                .await
                .map_err(e)?;
            for m in &hits {
                let text = kbcore::search::searchable_text(&m.body).unwrap_or_default();
                println!("#{:<4} {} {}: {text}", m.id, fmt_time(m.ts), m.sender);
            }
            println!(
                "{} hits{}",
                hits.len(),
                if p.done {
                    " (searched to the beginning)"
                } else {
                    ""
                }
            );
        }
        "search-all" => Box::pin(search_all(&c, &me, args)).await?,
        "bot-commands" => {
            let s = app_conv(&c, &arg(1, "bot-commands <conv>")?).await?;
            let b = c.bot_commands(&s.id).await.map_err(e)?;
            for cmd in &b.commands {
                let alias = b
                    .aliases
                    .get(&cmd.bot)
                    .map_or(String::new(), |a| format!(" ({a})"));
                let off = if b.disabled.contains(&cmd.bot) {
                    "  [bot disabled from listening]"
                } else {
                    ""
                };
                println!(
                    "!{} {}  — {}  [@{}{alias}]{off}",
                    cmd.name, cmd.usage, cmd.description, cmd.bot
                );
                if let Some((title, body)) = &cmd.extended {
                    println!("    {title}: {body}");
                }
            }
            if b.commands.is_empty() {
                println!("no bot commands");
            }
        }
        "say" => {
            let u = "say <conv> <text>";
            let s = app_conv(&c, &arg(1, u)?).await?;
            let m = c
                .send(&s.id, kbcore::crypto::random_bytes(), &arg(2, u)?, None)
                .await
                .map_err(e)?;
            println!(
                "sent #{}{}{}",
                m.id,
                m.bot
                    .map_or(String::new(), |b| format!(" (encrypted for @{b})")),
                explodes_in(m.explode)
            );
        }
        _ => unreachable!(),
    }
    c.lock().await;
    Ok(())
}

fn print_identity(id: &kbcore::identify::Identity) {
    use kbcore::identify::TrackStatus;
    let p = &id.profile;
    println!("{} (uid {})", id.username, id.uid);
    for (k, v) in [
        ("name", &p.full_name),
        ("location", &p.location),
        ("bio", &p.bio),
    ] {
        if !v.is_empty() {
            println!("  {k}: {}", v.replace('\n', " "));
        }
    }
    for (_, fp) in &id.pgp_keys {
        let up = fp.to_uppercase();
        let groups: Vec<&str> = (0..up.len())
            .step_by(4)
            .map(|i| &up[i..(i + 4).min(up.len())])
            .collect();
        println!("  PGP key fingerprint: {}", groups.join(" "));
    }
    for (t, a) in &id.crypto {
        println!("  {t}: {a}");
    }
    if let Some(s) = &id.stellar {
        println!("  stellar: {s}");
    }
    for r in &id.proofs {
        let what = format!("{} {}", r.kind.service(), r.kind.value());
        let status = match &r.result {
            None => "listed".to_string(),
            Some(Ok(())) if r.snoozed.is_some() => "OK (recently; check failed now)".into(),
            Some(Ok(())) => "OK".into(),
            Some(Err(e)) if e.status.is_soft() => format!("couldn't check: {e}"),
            Some(Err(e)) => format!("FAILED {e}"),
        };
        let diff = match (&r.diff, &r.remote_diff) {
            (Some(d), _) if d.breaks_tracking() => format!(" [{}]", d.text()),
            (_, Some(d)) if !d.same_as_tracked() => format!(" [{}]", d.text()),
            (Some(d), _) if !d.same_as_tracked() => format!(" [{}]", d.text()),
            _ => String::new(),
        };
        let url = if r.human_url.is_empty() {
            String::new()
        } else {
            format!("  {}", r.human_url)
        };
        println!("  {what}: {status}{diff}{url}");
    }
    let active = id.devices.iter().filter(|d| d.active).count();
    println!("  devices: {active} active ({} ever)", id.devices.len());
    match id.following_since {
        Some(t) => println!(
            "  you follow {} (since {})",
            id.username,
            fmt_time(t * 1000)
        ),
        None => println!("  you do not follow {}", id.username),
    }
    for p in id.problems() {
        println!("  WARNING: {p}");
    }
    let st = id.track_status();
    if matches!(
        st,
        TrackStatus::UpdateBrokenFailedProofs | TrackStatus::UpdateBrokenRevoked
    ) {
        println!("  status: {st:?} (changed since you followed)");
    } else {
        println!("  status: {st:?}");
    }
}

/// Identify `name` (checked, active mode), with our own follow state if logged in.
async fn identify_cli(
    name: &str,
    li: Option<&kbcore::client::LoggedIn>,
) -> Result<
    (
        kbcore::identify::Identity,
        Option<kbcore::identify::IdTable>,
    ),
    String,
> {
    use kbcore::identify;
    let e = |e: kbcore::Error| e.to_string();
    let anon_api;
    let anon_merkle;
    let (api, merkle) = match li {
        Some(li) => (&li.api, li.merkle.as_ref()),
        None => {
            anon_api = Api::new().map_err(e)?;
            anon_merkle = kbcore::merkle::Merkle::new(None);
            (&anon_api, &anon_merkle)
        }
    };
    let mine = match li {
        Some(li) => Some(identify::self_table(api, &li.user).await.map_err(e)?),
        None => None,
    };
    let kits = identify::Kits::default();
    let cache = identify::ProofCache::default();
    let net = identify::Http::new().map_err(e)?;
    let cx = identify::Ctx {
        api,
        merkle,
        kits: &kits,
        cache: &cache,
        net: &net,
    };
    let (id, _) =
        identify::identify_user(&cx, UserRef::Name(name), None, mine.as_ref(), true, true)
            .await
            .map_err(e)?;
    eprintln!(
        "sigchain verified, anchored in Merkle root {}",
        merkle.pin().seqno
    );
    Ok((id, mine))
}

/// `kbcli search-all <query>` (boxed: its future is large).
async fn search_all(c: &kbcore::client::Client, me: &str, args: &[String]) -> Result<(), String> {
    let e = |e: kbcore::Error| e.to_string();
    use kbcore::search::all::{self, Event, Phase};
    let q = kbcore::search::Query::parse(&args[1..].join(" "), me);
    if q.is_empty() {
        return Err("usage: kbcli search-all <query>".into());
    }
    // Names for the output (the search itself needs none).
    let names: std::collections::HashMap<String, String> = c
        .inbox()
        .await
        .map_err(e)?
        .into_iter()
        .map(|s| {
            let n = match &s.channel {
                Some(ch) => format!("{}#{ch}", s.name),
                None => s.name.clone(),
            };
            (s.id, n)
        })
        .collect();
    let limit = std::env::var("KB_SEARCH_LIMIT").ok().and_then(|v| v.parse().ok()).unwrap_or(all::TOTAL);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let t0 = std::time::Instant::now();
    let search = async {
        all::run(c, &q, None, limit, &tx).await;
        drop(tx);
    };
    let print = async {
        let mut groups: std::collections::BTreeMap<String, Vec<kbcore::client::ChatMessage>> = Default::default();
        let (mut scanned, mut convs, mut failed, mut phase_at) = (0usize, 0usize, 0usize, t0);
        let mut end = None;
        while let Some(ev) = rx.recv().await {
            match ev {
                Event::Plan(p) => convs = p.convs.len(),
                Event::Phase(Phase::Cached) => phase_at = std::time::Instant::now(),
                Event::Phase(Phase::Online) => {
                    eprintln!(
                        "  cached phase: {} ms, {scanned} messages, {} hits",
                        phase_at.elapsed().as_millis(),
                        groups.values().map(Vec::len).sum::<usize>()
                    );
                    phase_at = std::time::Instant::now();
                }
                Event::Conv { state, hits, scanned: n, .. } => {
                    scanned += n;
                    groups.entry(state.conv).or_default().extend(hits);
                }
                Event::Failed { state, error } => {
                    failed += 1;
                    eprintln!("  {}: failed: {error}", names.get(&state.conv).map_or("?", |s| s.as_str()));
                }
                Event::End { paused } => end = Some(paused),
                Event::Error(err) => eprintln!("search failed: {err}"),
            }
        }
        eprintln!("  last phase: {} ms", phase_at.elapsed().as_millis());
        let mut order: Vec<(&String, &Vec<kbcore::client::ChatMessage>)> =
            groups.iter().filter(|(_, v)| !v.is_empty()).collect();
        order.sort_by_key(|(_, v)| std::cmp::Reverse(v.first().map(|m| m.ts)));
        for (conv, hits) in &order {
            println!("{}", names.get(*conv).map_or("?", |s| s.as_str()));
            for m in hits.iter() {
                let text = kbcore::search::searchable_text(&m.body).unwrap_or_default();
                println!("  #{:<4} {} {}: {}", m.id, fmt_time(m.ts), m.sender, all::snippet(&text, q.text(), 80));
            }
        }
        println!(
            "{} hits in {} conversations; {convs} conversations, {scanned} messages searched, {failed} failed, {} ms{}",
            order.iter().map(|(_, v)| v.len()).sum::<usize>(),
            order.len(),
            t0.elapsed().as_millis(),
            if end == Some(true) { " (paused at the hit limit)" } else { "" }
        );
    };
    tokio::join!(search, print);
    Ok(())
}

async fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some(
            cmd @ ("team-info" | "team-audit" | "team-rotate" | "team-create" | "team-add" | "team-rm" | "team-role"
            | "team-leave" | "team-desc" | "team-dismiss" | "team-retry" | "channels" | "channel-create" | "channel-join"
            | "channel-leave" | "headline" | "mute" | "hide" | "convs" | "search" | "search-all" | "history"
            | "cache-status" | "cache-size" | "cache-clear" | "cache-on" | "cache-off"
            | "bot-commands" | "say"),
        ) => run_app(cmd, args).await,
        Some("provision") => {
            let name = args.get(1).ok_or("usage: kbcli provision <device name>")?;
            let (path, pw) = vault_args()?.ok_or("set KB_VAULT to the vault to keep the device keys in")?;
            let username = read_input("KB_USER", "username", false)?;
            let phrase = read_input("KB_PAPERKEY", "paper key", true)?;
            let c = kbcore::client::Client::new(path);
            let e = |e: kbcore::Error| e.to_string();
            match c.vault_state() {
                kbcore::client::VaultPresence::Missing => c.create_vault(&pw).await.map_err(e)?,
                kbcore::client::VaultPresence::Locked => {
                    if c.unlock(&pw).await.map_err(e)?.is_some() {
                        // An unfinished provisioning, or a paper-only login, of this vault.
                        let a = c.provision(name).await.map_err(e)?;
                        println!("provisioned {name:?} for {}", a.username);
                        return Ok(());
                    }
                }
            }
            let mode = kbcore::client::LoginMode::Provision(name.clone());
            let a = c.login(&username, &phrase, mode).await.map_err(e)?;
            let d = c.device().await.map_err(e)?;
            println!("provisioned device {:?} for {}; the paper key is not stored", d.name, a.username);
            c.lock().await;
            Ok(())
        }
        Some("signup") => {
            let (path, pw) = vault_args()?.ok_or("set KB_VAULT to the (new) vault to keep the new device's keys in")?;
            let c = kbcore::client::Client::new(path);
            let e = |e: kbcore::Error| e.to_string();
            match c.vault_state() {
                kbcore::client::VaultPresence::Missing => c.create_vault(&pw).await.map_err(e)?,
                kbcore::client::VaultPresence::Locked => {
                    if c.unlock(&pw).await.map_err(e)?.is_some() {
                        // An interrupted sign-up (or another login) of this vault.
                        let r = c.finish_pending().await.map_err(e);
                        c.lock().await;
                        let a = r?.ok_or("the interrupted sign-up was discarded; run kbcli signup again")?;
                        println!("this vault holds the account {}", a.username);
                        return Ok(());
                    }
                }
            }
            let username = read_input("KB_USER", "username", false)?;
            let email = std::env::var("KB_EMAIL").ok().filter(|v| !v.trim().is_empty());
            let name = std::env::var("KB_DEVICE_NAME")
                .unwrap_or_else(|_| kbcore::provision::default_device_name().to_string());
            match c.username_availability(&username).await.map_err(e)? {
                kbcore::client::Availability::Available => {}
                kbcore::client::Availability::Taken => {
                    return Err(format!("{} Did you mean to log in?", kbcore::signup::USERNAME_TAKEN));
                }
                kbcore::client::Availability::Unavailable(m) => return Err(m),
            }
            eprintln!(
                "By creating an account you accept the Keybase Acceptable Use Policy: {}",
                kbcore::signup::AUP_URL
            );
            let r = c.signup(&username, email.as_deref(), &name).await;
            let r = match r {
                Ok(a) => c.device().await.map(|d| (a, d)).map_err(e),
                Err(err) => Err(e(err)),
            };
            c.lock().await;
            let (a, d) = r?;
            println!("created the account {} with this computer as device {:?} (random password; keys in the vault)", a.username, d.name);
            eprintln!("Next: make a paper key (kbcli paperkey) — it is the only way back into the account if this computer is lost.");
            Ok(())
        }
        Some("paperkey") => {
            let (c, _) = app_client().await?;
            let k = match c.create_paper_key().await {
                Ok(k) => k,
                Err(e) => {
                    c.lock().await;
                    return Err(e.to_string());
                }
            };
            eprintln!("===============================");
            eprintln!("IMPORTANT: PAPER KEY GENERATION");
            eprintln!("===============================\n");
            eprintln!("This is a private key.");
            eprintln!("  1. you must write it down");
            eprintln!("  2. the first two words (\"{}\") are a public label", k.name());
            eprintln!("  3. it can be used to recover data");
            eprintln!("  4. it can provision new keys/devices, so put it in your wallet");
            eprintln!("  5. just like any other device, it'll be revokable/replaceable if you lose it\n");
            eprintln!("Your paper key is (shown only this once):\n");
            let shown = {
                use std::io::Write;
                let mut out = std::io::stdout().lock();
                writeln!(out, "{}", k.phrase()).and_then(|_| out.flush())
            };
            let id = k.device_id().to_owned();
            drop(k);
            // Only once the phrase was written out: the GUI's paper key step after a sign-up
            // is done.
            if shown.is_ok()
                && let Err(e) = c.paper_key_prompt_done(Some(&id)).await
            {
                eprintln!("note: {e}");
            }
            c.lock().await;
            shown.map_err(|e| e.to_string())?;
            eprintln!("\nWrite it down....now!");
            Ok(())
        }
        Some("provision-device") => {
            let usage = "usage: kbcli provision-device <device name> [computer|phone]";
            let name = args.get(1).ok_or(usage)?;
            let other = match args.get(2).map(String::as_str) {
                None | Some("computer") => kbcore::client::OtherDevice::Computer,
                Some("phone") => kbcore::client::OtherDevice::Phone,
                Some(_) => return Err(usage.into()),
            };
            let (path, pw) = vault_args()?.ok_or("set KB_VAULT to the vault to keep the device keys in")?;
            let username = read_input("KB_USER", "username", false)?;
            let c = kbcore::client::Client::new(path);
            let e = |e: kbcore::Error| e.to_string();
            match c.vault_state() {
                kbcore::client::VaultPresence::Missing => c.create_vault(&pw).await.map_err(e)?,
                kbcore::client::VaultPresence::Locked => {
                    if c.unlock(&pw).await.map_err(e)?.is_some() {
                        return Err("this vault is already logged in".into());
                    }
                }
            }
            let dl = c.start_device_login(&username, name, other).await.map_err(e)?;
            let qr = kbcore::qr::QrCode::encode_with(dl.phrase().as_bytes(), kbcore::qr::Ecc::Low, 4, None)
                .ok_or("phrase too long for a QR code")?;
            println!("{}", qr.to_half_blocks(2));
            println!("On your other device, add a new device and type this secret phrase:\n\n    {}\n", dl.phrase());
            println!("Or type the secret phrase your other device shows here, then Enter:");
            // Typed phrases: checked as the official prompt does (up to 10 attempts).
            let typing = dl.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
                for _ in 0..10 {
                    let Ok(Some(line)) = lines.next_line().await else { return };
                    let line = Zeroizing::new(line);
                    if line.trim().is_empty() {
                        continue;
                    }
                    match typing.enter_phrase(&line).await {
                        Ok(()) => {
                            eprintln!("phrase accepted; connecting…");
                            return;
                        }
                        Err(err) => eprintln!("{}", err.to_string().trim_start_matches("login: ")),
                    }
                }
            });
            let r = match c.finish_device_login(&dl).await {
                Ok(a) => c.device().await.map(|d| (a, d)),
                Err(err) => Err(err),
            };
            c.lock().await;
            // Exit now: the runtime would wait for the blocking stdin read.
            match r {
                Ok((a, d)) => {
                    println!("provisioned device {:?} for {}", d.name, a.username);
                    std::process::exit(0)
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    std::process::exit(1)
                }
            }
        }
        Some("login") => {
            // Without KB_VAULT nothing is written to disk.
            let li = login().await?;
            println!("logged in (sesscheck OK)");
            print_user(&li.user);
            println!("device id:  {} ({:?})", li.device_id, li.device_name);
            match li.puks.latest() {
                Some((g, k)) => println!(
                    "PUK secrets: generations 1..={g} opened and verified (latest enc {})",
                    k.dh.kid()
                ),
                None => println!("PUK secrets: none"),
            }
            Ok(())
        }
        Some("leaf-at") => {
            // Dev aid: a user's or team's Merkle leaf at a historical root, bound to the
            // current root by skip pointers.
            let usage = "usage: kbcli leaf-at <uid | team id> <root seqno>";
            let (Some(id), Some(s)) = (args.get(1), args.get(2).and_then(|s| s.parse().ok()))
            else {
                return Err(usage.into());
            };
            let li = login().await?;
            let (root, leaf) = li
                .merkle
                .lookup_historical(&li.api, id, kbcore::merkle::At::Seqno(s))
                .await
                .map_err(|e| e.to_string())?;
            println!("root {} ({}), linked from {}", root.seqno, hex::encode(root.hash_meta), li.merkle.pin().seqno);
            println!("{leaf:?}");
            Ok(())
        }
        Some("raw") => {
            // Dev aid: authenticated GET of an API endpoint, JSON to stdout.
            let endpoint = args.get(1).ok_or("usage: kbcli raw <endpoint> [k=v ...]")?;
            let kv: Vec<(&str, &str)> =
                args[2..].iter().filter_map(|a| a.split_once('=')).collect();
            let li = login().await?;
            let r = li
                .api
                .get_json(endpoint, &kv, kbcore::api::Auth::Required, &[0])
                .await
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&r).unwrap());
            Ok(())
        }
        Some("team") => {
            // `a,b` (implicit team of those users) or a root team name.
            let name = args
                .get(1)
                .ok_or("usage: kbcli team <name | user1,user2>")?;
            let li = login().await?;
            let me = Some((&li.user, &li.puks));
            let pins = Default::default();
            let pins = user::Direct {
                api: &li.api,
                merkle: &li.merkle,
                pins: &pins,
            };
            let t = if name.contains(',') {
                kbcore::team::load_implicit(&li.api, &li.merkle, name, me, &pins).await
            } else {
                kbcore::team::load_by_name(&li.api, &li.merkle, name, me, &pins).await
            }
            .map_err(|e| e.to_string())?;
            println!("team verified: {} ({})", t.id, t.name);
            if t.implicit {
                println!(
                    "display name: {}",
                    t.implicit_display_name().map_err(|e| e.to_string())?
                );
            }
            for (uv, role) in &t.members {
                let uid = uv.split('%').next().unwrap_or(uv);
                let name = t.usernames.get(uid).map_or("?", String::as_str);
                println!("member: {name:<14} {uv} {role:?}");
            }
            for g in t.ptks.values() {
                let src = if g.hidden { "hidden" } else { "visible" };
                println!(
                    "PTK gen {} ({src} seqno {}) sig {}",
                    g.generation, g.seqno, g.sig_kid
                );
            }
            if let Some(tail) = t.tail() {
                println!("chain tail: seqno {} {}", tail.seqno, tail.hash);
            }
            println!(
                "anchored in Merkle root {} (hidden chain: {} links, {} ratchets)",
                li.merkle.pin().seqno,
                t.hidden_links.len(),
                t.ratchets.len()
            );
            match t.chat_key(t.latest_generation()) {
                Ok(_) => println!(
                    "CHAT key: generation {} derived (seed + RKM)",
                    t.latest_generation()
                ),
                Err(e) => println!("CHAT key: {e}"),
            }
            Ok(())
        }
        Some("inbox") => {
            let mut c = Chat::connect().await?;
            let convs = chat::get_inbox(&c.rpc, &[]).await.map_err(|e| e.to_string())?;
            let session = c.li.api.session().ok_or("no session")?.clone();
            let counts = chat::unread_counts(&c.rpc, &session).await;
            if let Err(e) = &counts {
                eprintln!("(no badge counts: {e})");
            }
            let counts = counts.unwrap_or_default();
            for conv in &convs {
                let name = c.name(conv).await;
                let unread = match counts.get(&conv.id) {
                    Some(n) if *n > 0 => format!(" *{n} unread*"),
                    _ if conv.unread() => " *unread*".into(),
                    _ => String::new(),
                };
                let retention = conv
                    .retention
                    .summary()
                    .map_or(String::new(), |r| format!("  retention: {r}"));
                println!("{}  {name}  (max msg {}){unread}{retention}", &conv.id_hex()[..16], conv.max_msgid);
            }
            Ok(())
        }
        Some("read") if std::env::var_os("KB_VAULT").is_some() => {
            // With a vault, read as the app does: exploding messages are opened with the
            // vault's ephemeral keys and shown with their countdowns.
            let want = args.get(1).ok_or("usage: kbcli read <conv id prefix | name>")?;
            let (c, _) = app_client().await?;
            let id = app_conv(&c, want).await?.id;
            let page = c.thread_page(&id).await.map_err(|e| e.to_string());
            c.lock().await;
            let (msgs, _) = page?;
            println!("conversation {id}");
            for m in &msgs {
                print_app_message(m);
            }
            Ok(())
        }
        Some("send") if args.get(1).is_some_and(|a| a == "--explode") => {
            // kbcli send --explode <lifetime> <conv> <text>: an exploding message (30s..7d).
            let usage = "usage: kbcli send --explode <30s..7d> <conv> <text>";
            let (Some(life), Some(want), Some(text)) = (args.get(2), args.get(3), args.get(4)) else {
                return Err(usage.into());
            };
            let lifetime = kbcore::ephemeral::parse_lifetime(life)
                .ok_or("the lifetime must be 30s..7d (e.g. 30s, 5m, 1h, 1d)")?;
            let (c, _) = app_client().await?;
            let id = app_conv(&c, want).await?.id;
            let outbox = kbcore::crypto::random_bytes::<16>();
            let m = c
                .send_exploding(&id, outbox, text, None, lifetime)
                .await
                .map_err(|e| e.to_string());
            c.lock().await;
            let m = m?;
            // (A retention policy may have shortened it.)
            println!("sent exploding message #{}{}", m.id, explodes_in(m.explode));
            Ok(())
        }
        Some("send") if std::env::var_os("KB_VAULT").is_some() => {
            // With a vault, send as the app does (a retention policy that makes messages
            // explode is applied with the vault's ephemeral keys).
            let (Some(want), Some(text)) = (args.get(1), args.get(2)) else {
                return Err("usage: kbcli send <conv> <text> [outbox id hex]".into());
            };
            let outbox: [u8; 16] = match args.get(3) {
                Some(h) => hex::decode(h)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or("the outbox id must be 16 bytes of hex")?,
                None => kbcore::crypto::random_bytes::<16>(),
            };
            let (c, _) = app_client().await?;
            let id = app_conv(&c, want).await?.id;
            let m = c.send(&id, outbox, text, None).await.map_err(|e| e.to_string());
            c.lock().await;
            let m = m?;
            println!("sent message #{}{} (outbox id {})", m.id, explodes_in(m.explode), hex::encode(outbox));
            Ok(())
        }
        Some("read") => {
            // <conv>: a conversation id (prefix) or its verified name (`a,b` / `team#channel`).
            let want = args.get(1).ok_or("usage: kbcli read <conv id prefix | name>")?;
            let num: u32 = args.get(2).and_then(|n| n.parse().ok()).unwrap_or(50);
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            println!("conversation {} {}", conv.id_hex(), c.name(&conv).await);
            let (boxed, _) = chat::get_thread(&c.rpc, &conv.id, num, None).await.map_err(|e| e.to_string())?;
            let items = c.unbox_all(&conv, &boxed).await?;
            let team = c.teams.get(&hex::encode(&conv.tlfid));
            for m in chat::render(&items, team, &c.users) {
                let edited = match (m.edited, m.reply_to) {
                    (true, Some(p)) => format!(" (edited, reply to #{p})"),
                    (true, None) => " (edited)".into(),
                    (false, Some(p)) => format!(" (reply to #{p})"),
                    (false, None) => String::new(),
                };
                let text = match &m.explode {
                    Some(x) if x.exploded => match &x.exploded_by {
                        Some(by) => format!("[EXPLODED BY {by}]"),
                        None => "[EXPLODED]".into(),
                    },
                    _ => m.text.unwrap_or_else(|e| format!("<unable to decrypt: {e}>")),
                };
                let bot = if m.sender_is_bot { " (bot)" } else { "" };
                let for_bot = m.bot.as_ref().map_or(String::new(), |b| format!(" [encrypted for @{b}]"));
                println!("#{:<4} {} {}{bot} [{}]: {text}{edited}{for_bot}", m.id, fmt_time(m.ctime), m.sender, m.device);
                for (emoji, who) in &m.reactions {
                    println!("        {emoji} by {}", who.join(", "));
                }
                for w in &m.warnings {
                    println!("        warning: {w}");
                }
                if let Some(a) = &m.attachment {
                    let preview = match &a.preview {
                        Some(p) => format!("preview {} {:?}", p.mime_type, p.dims),
                        None => "no preview".into(),
                    };
                    println!(
                        "        file: {:?} title {:?}, {} bytes, {:?}, dims {:?}, {preview}",
                        a.filename, a.title, a.size, a.mime_type, a.dims
                    );
                }
            }
            Ok(())
        }
        Some("send") => {
            // kbcli send <conv> <text> [outbox-id-hex]: reusing an outbox id is a retry.
            let (Some(want), Some(text)) = (args.get(1), args.get(2)) else {
                return Err("usage: kbcli send <conv> <text> [outbox id hex]".into());
            };
            let outbox = match args.get(3) {
                Some(h) => hex::decode(h).map_err(|e| e.to_string())?,
                None => kbcore::crypto::random_bytes::<16>().to_vec(),
            };
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            if let Some(forced) = conv.forced_lifetime() {
                // Its retention policy makes messages explode, which needs a device's ephemeral
                // keys (with KB_VAULT, `send` goes through the app's client).
                return Err(format!(
                    "messages in this conversation must explode within {} (its retention \
                     policy); exploding messages need a device of our own: set KB_VAULT",
                    kbcore::chat::retention::title(forced)
                ));
            }
            let (page, _) = chat::get_thread(&c.rpc, &conv.id, 50, None).await.map_err(|e| e.to_string())?;
            let recent = c.unbox_all(&conv, &page).await?;
            let cx = chat::SendCtx {
                conv: &conv,
                team: c.teams.get(&hex::encode(&conv.tlfid)),
                me: &c.li.user,
                device_id: &c.li.device_id,
                signer: &c.li.keys.sig,
                users: &c.users,
                merkle: &c.li.merkle,
            };
            let mut draft = chat::Draft::text(text, None).map_err(|e| e.to_string())?;
            let src = user::Direct { api: &c.li.api, merkle: &c.li.merkle, pins: &Default::default() };
            chat::resolve_mentions(&c.li.api, &cx, &src, &mut draft).await;
            let item = chat::send(&c.rpc, &c.li.api, &cx, &recent, &outbox, draft)
                .await
                .map_err(|e| e.to_string())?;
            println!("sent message #{} (outbox id {})", item.id, hex::encode(&outbox));
            Ok(())
        }
        Some("upload") => {
            let (Some(want), Some(path)) = (args.get(1), args.get(2)) else {
                return Err("usage: kbcli upload <conv> <path> [title]".into());
            };
            let title = args.get(3).cloned().unwrap_or_default();
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            if conv.forced_lifetime().is_some() {
                return Err(kbcore::client::FORCED_ATTACHMENT.into());
            }
            let outbox = kbcore::crypto::random_bytes::<16>();
            let last = std::sync::atomic::AtomicU64::new(u64::MAX);
            let progress = |d: u64, t: u64| {
                let pct = d * 100 / t.max(1);
                if last.swap(pct, std::sync::atomic::Ordering::Relaxed) != pct {
                    eprint!("\ruploading {pct}% of {t} bytes");
                }
            };
            let body = attachments::upload_file(
                &c.rpc,
                &conv.id,
                &outbox,
                std::path::Path::new(path),
                &title,
                &progress,
            )
            .await
            .map_err(|e| e.to_string())?;
            eprintln!();
            let (page, _) = chat::get_thread(&c.rpc, &conv.id, 50, None).await.map_err(|e| e.to_string())?;
            let recent = c.unbox_all(&conv, &page).await?;
            let cx = chat::SendCtx {
                conv: &conv,
                team: c.teams.get(&hex::encode(&conv.tlfid)),
                me: &c.li.user,
                device_id: &c.li.device_id,
                signer: &c.li.keys.sig,
                users: &c.users,
                merkle: &c.li.merkle,
            };
            let mut draft = chat::Draft::attachment(body);
            let src = user::Direct { api: &c.li.api, merkle: &c.li.merkle, pins: &Default::default() };
            chat::resolve_mentions(&c.li.api, &cx, &src, &mut draft).await;
            let item = chat::send(&c.rpc, &c.li.api, &cx, &recent, &outbox, draft)
                .await
                .map_err(|e| e.to_string())?;
            println!("posted attachment #{}", item.id);
            Ok(())
        }
        Some("download") if std::env::var_os("KB_VAULT").is_some() && args.get(4).is_none() => {
            // With a vault, download as the app does (exploding attachments open with the
            // vault's ephemeral keys, and not at all once exploded).
            let usage = "usage: kbcli download <conv> <id> <out path>";
            let (Some(want), Some(id), Some(out)) =
                (args.get(1), args.get(2).and_then(|i| i.parse::<u64>().ok()), args.get(3))
            else {
                return Err(usage.into());
            };
            let (c, _) = app_client().await?;
            let conv = app_conv(&c, want).await?.id;
            let progress = |_: u64, _: u64| {};
            let r = c
                .download_attachment(&conv, id, std::path::Path::new(out), attachments::SaveMode::Replace, &progress)
                .await
                .map_err(|e| e.to_string());
            c.lock().await;
            let (n, path) = r?;
            println!("saved {n} bytes to {}", path.display());
            Ok(())
        }
        Some("download") => {
            let usage = "usage: kbcli download <conv> <id> <out path> [preview]";
            let (Some(want), Some(id), Some(out)) =
                (args.get(1), args.get(2).and_then(|i| i.parse::<u64>().ok()), args.get(3))
            else {
                return Err(usage.into());
            };
            let preview = args.get(4).is_some_and(|a| a == "preview");
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            // The same resolution as the app: the body plus the sender's latest upload.
            let items = c.history(&conv, id).await?;
            let team = c.teams.get(&hex::encode(&conv.tlfid));
            let a = chat::resolve_attachment(&items, id, team).map_err(|e| e.to_string())?;
            let sender = items
                .iter()
                .find(|i| i.id == id)
                .and_then(|i| i.msg.as_ref().ok())
                .map(|m| m.sender_name.clone())
                .unwrap_or_default();
            let asset = if preview {
                a.preview_asset().ok_or("no preview")?
            } else {
                &a.object
            };
            // Written to a temporary sibling (0600) and moved over `out` only once verified.
            let mut file = attachments::OutputFile::create(std::path::Path::new(out), attachments::SaveMode::Replace)
                .await
                .map_err(|e| e.to_string())?;
            let last = std::sync::atomic::AtomicU64::new(u64::MAX);
            let progress = |d: u64, t: u64| {
                let pct = d * 100 / t.max(1);
                if last.swap(pct, std::sync::atomic::Ordering::Relaxed) != pct {
                    eprint!("\rdownloading {pct}% of {t} bytes");
                }
            };
            let r = attachments::download_asset(&c.rpc, &conv.id, asset, file.file(), &progress).await;
            eprintln!();
            // On failure `file` is dropped: its temporary file is removed, `out` is untouched.
            let n = r.map_err(|e| e.to_string())?;
            file.commit().await.map_err(|e| e.to_string())?;
            println!(
                "saved {n} bytes of {:?} ({}) from {} to {out}",
                asset.filename, asset.mime_type, sender
            );
            Ok(())
        }
        Some(cmd @ ("edit" | "delete" | "reply" | "react")) if std::env::var_os("KB_VAULT").is_some() => {
            // With a vault, as the app does: exploding messages can be edited (the edit
            // explodes with them) and exploded early ("explode now"), and replies follow the
            // conversation's retention policy.
            let usage = "usage: kbcli edit|reply <conv> <id> <text> | delete <conv> <id> | react <conv> <id> <:emoji:>";
            let (Some(want), Some(target)) = (args.get(1), args.get(2).and_then(|i| i.parse::<u64>().ok())) else {
                return Err(usage.into());
            };
            let (c, _) = app_client().await?;
            let conv = app_conv(&c, want).await?.id;
            let r = match (cmd, args.get(3)) {
                ("edit", Some(text)) => c.edit(&conv, target, text).await,
                ("reply", Some(text)) => {
                    let outbox = kbcore::crypto::random_bytes::<16>();
                    c.send(&conv, outbox, text, Some(target)).await.map(|m| vec![m])
                }
                ("react", Some(emoji)) => c.react(&conv, target, emoji).await,
                ("edit" | "reply" | "react", None) => Err(kbcore::Error::Ephemeral(usage.into())),
                _ => c.delete(&conv, target).await,
            }
            .map_err(|e| e.to_string());
            c.lock().await;
            for m in &r? {
                print_app_message(m);
            }
            Ok(())
        }
        Some(cmd @ ("reply" | "edit" | "delete" | "react")) => {
            let usage = "usage: kbcli reply|edit <conv> <id> <text> | delete <conv> <id> | react <conv> <id> <:emoji:>";
            let (Some(want), Some(target)) = (args.get(1), args.get(2).and_then(|i| i.parse::<u64>().ok())) else {
                return Err(usage.into());
            };
            let arg = args.get(3).cloned();
            if cmd != "delete" && arg.is_none() {
                return Err(usage.into());
            }
            let arg = arg.unwrap_or_default();
            let mut c = Chat::connect().await?;
            let assets = std::cell::RefCell::new(Vec::new());
            c.post(want, target, |items, me| match cmd {
                "reply" => chat::Draft::text(&arg, Some((target, &chat::target_sender(items, target)?))),
                "edit" => {
                    chat::check_editable(items, target, me)?;
                    Ok(chat::Draft::edit(target, &arg))
                }
                "delete" => {
                    let ids = chat::delete_ids(items, target, me)?;
                    *assets.borrow_mut() = chat::assets_of(items, &ids);
                    Ok(chat::Draft::delete(ids))
                }
                _ => match chat::own_reaction(items, target, &arg, me) {
                    Some(r) => Ok(chat::Draft::delete(vec![r])),
                    None => chat::Draft::reaction(target, &arg, &chat::target_sender(items, target)?),
                },
            })
            .await?;
            let assets = assets.into_inner();
            if !assets.is_empty() {
                let conv = c.find(want).await?;
                match attachments::delete_assets(&c.rpc, &conv.id, &assets).await {
                    Ok(()) => println!("deleted {} attachment object(s) from S3", assets.len()),
                    Err(e) => eprintln!("could not delete the attachment from S3: {e}"),
                }
            }
            Ok(())
        }
        Some("gregor") => {
            // Dev aid: the user's gregor items in categories with this prefix (e.g. team.clkr).
            let prefix = args.get(1).map_or("team.", String::as_str);
            let c = Chat::connect().await?;
            let items = chat::gregor_state(&c.rpc, &c.li.user.uid, &c.li.device_id, prefix)
                .await
                .map_err(|e| e.to_string())?;
            for i in items {
                println!("{} {} {}", hex::encode(&i.msg_id), i.category, String::from_utf8_lossy(&i.body));
            }
            // `gregor <prefix> dismiss <msg id hex>`: dismiss one item.
            if let (Some("dismiss"), Some(id)) = (args.get(2).map(String::as_str), args.get(3)) {
                let id = hex::decode(id).map_err(|e| e.to_string())?;
                chat::gregor_dismiss(&c.rpc, &c.li.user.uid, &id).await.map_err(|e| e.to_string())?;
                println!("dismissed");
            }
            Ok(())
        }
        Some("typing") => {
            let (Some(want), Some(on)) = (args.get(1), args.get(2)) else {
                return Err("usage: kbcli typing <conv> on|off".into());
            };
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            chat::update_typing(&c.rpc, &c.li.user.uid, &c.li.device_id, &conv.id, on == "on")
                .await
                .map_err(|e| e.to_string())?;
            println!("typing {on}");
            Ok(())
        }
        Some("older") => {
            // The newest page and an older page share one thread index (cross-page checks).
            let (Some(want), Some(before)) = (args.get(1), args.get(2).and_then(|i| i.parse::<u64>().ok())) else {
                return Err("usage: kbcli older <conv> <before id> [n]".into());
            };
            let num: u32 = args.get(3).and_then(|n| n.parse().ok()).unwrap_or(20);
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            let (newest, _) = chat::get_thread(&c.rpc, &conv.id, 50, None).await.map_err(|e| e.to_string())?;
            let (older, more) = chat::get_thread_before(&c.rpc, &conv.id, num, before).await.map_err(|e| e.to_string())?;
            let mut index = chat::ThreadIndex::default();
            let mut a = c.unbox_all(&conv, &newest).await?;
            index.check(&mut a);
            let mut b = c.unbox_all(&conv, &older).await?;
            index.check(&mut b);
            let team = c.teams.get(&hex::encode(&conv.tlfid));
            for m in chat::render(&b, team, &c.users) {
                let text = match &m.explode {
                    Some(x) if x.exploded => match &x.exploded_by {
                        Some(by) => format!("[EXPLODED BY {by}]"),
                        None => "[EXPLODED]".into(),
                    },
                    _ => m.text.unwrap_or_else(|e| format!("<unable to decrypt: {e}>")),
                };
                println!("#{:<4} {} {}: {text}", m.id, fmt_time(m.ctime), m.sender);
            }
            println!("({} messages older than #{before}; more: {more})", b.len());
            Ok(())
        }
        Some("mark-read") => {
            let want = args.get(1).ok_or("usage: kbcli mark-read <conv>")?;
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            chat::mark_as_read(&c.rpc, &conv.id, conv.max_msgid, false).await.map_err(|e| e.to_string())?;
            println!("marked read up to #{}", conv.max_msgid);
            Ok(())
        }
        Some("mark-unread") => {
            let (Some(want), Some(Ok(from))) = (args.get(1), args.get(2).map(|n| n.parse::<u64>())) else {
                return Err("usage: kbcli mark-unread <conv> <id>".into());
            };
            let upto = kbcore::client::unread_marker(from).map_err(|e| e.to_string())?;
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            chat::mark_as_read(&c.rpc, &conv.id, upto, true).await.map_err(|e| e.to_string())?;
            println!("marked unread from #{from} (read up to #{upto})");
            Ok(())
        }
        Some("watch") => {
            // Print pushed new messages until interrupted; reconnects on its own.
            let mut c = Chat::connect().await?;
            let session = c.li.api.session().ok_or("no session")?.clone();
            let (conn, mut events) = kbcore::conn::ChatConn::spawn(session);
            let mut convs: HashMap<Vec<u8>, chat::Conversation> = HashMap::new();
            while let Some(ev) = events.recv().await {
                match ev {
                    kbcore::conn::ConnEvent::State(s) => eprintln!("[connection: {s:?}]"),
                    kbcore::conn::ConnEvent::Activity(chat::Activity::ConvChanged { conv_id, action }) => {
                        println!("[{action} in {}]", &hex::encode(&conv_id)[..16]);
                    }
                    kbcore::conn::ConnEvent::Activity(chat::Activity::TeamChanged { team_ids }) => {
                        println!("[team change: {team_ids:?}]");
                    }
                    kbcore::conn::ConnEvent::Activity(chat::Activity::TeamRetention { team_id }) => {
                        println!("[team retention policy changed: {team_id}]");
                    }
                    kbcore::conn::ConnEvent::Activity(chat::Activity::KeyChanged) => {
                        println!("[our keys changed]");
                    }
                    kbcore::conn::ConnEvent::Activity(chat::Activity::RotateRequest(i)) => {
                        println!("[key rotation request: {:?}]", chat::parse_clkr(&i.body));
                    }
                    kbcore::conn::ConnEvent::Activity(chat::Activity::Unread { conv_id, count, diff, .. }) => {
                        let d = if diff { "+" } else { "" };
                        println!("[unread badge {d}{count} in {}]", &hex::encode(&conv_id)[..16]);
                    }
                    kbcore::conn::ConnEvent::Activity(chat::Activity::Typing { conv_id, uid, typing, .. }) => {
                        println!("[typing={typing} uid {uid} in {}]", &hex::encode(&conv_id)[..16]);
                    }
                    kbcore::conn::ConnEvent::Activity(chat::Activity::NewMessage { conv_id, boxed }) => {
                        if !convs.contains_key(&conv_id) {
                            let rpc = conn.rpc(std::time::Duration::from_secs(30)).await.map_err(|e| e.to_string())?;
                            for conv in chat::get_inbox(&rpc, &[]).await.map_err(|e| e.to_string())? {
                                convs.insert(conv.id.clone(), conv);
                            }
                        }
                        let Some(conv) = convs.get(&conv_id).cloned() else { continue };
                        let name = c.name(&conv).await;
                        let items = c.unbox_all(&conv, std::slice::from_ref(&boxed)).await?;
                        for it in items {
                            let text = match &it.msg {
                                Ok(m) => format!("{} [{}]: {:?}", m.sender_name, m.device_name, m.body),
                                Err(e) => format!("<unable to decrypt: {e}>"),
                            };
                            println!("{name} #{} {} {text}", it.id, fmt_time(it.ctime));
                        }
                    }
                }
            }
            Ok(())
        }
        Some("users") => {
            let q = args[1..].join(" ");
            if q.trim().is_empty() {
                return Err("usage: kbcli users <query>".into());
            }
            let api = Api::new().map_err(|e| e.to_string())?;
            for h in user::search(&api, &q, 20).await.map_err(|e| e.to_string())? {
                println!("{:<17} {}", h.username, h.full_name.unwrap_or_default());
            }
            Ok(())
        }
        Some("newconv") => {
            let names: Vec<String> = args
                .get(1)
                .ok_or("usage: kbcli newconv <user1,user2,...>")?
                .split(',')
                .map(String::from)
                .collect();
            let c = Chat::connect().await?;
            let s = kbcore::impteam::Session {
                api: &c.li.api,
                merkle: &c.li.merkle,
                rpc: &c.rpc,
                me: &c.li.user,
                puks: &c.li.puks,
                device_id: &c.li.device_id,
                keys: &c.li.keys,
            };
            let dir = user::Direct {
                api: &c.li.api,
                merkle: &c.li.merkle,
                pins: &Default::default(),
            };
            let o = kbcore::impteam::open_or_create(&s, &dir, &names)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "conversation {} ({}), team {}{}{}",
                o.conv.id_hex(),
                o.team.implicit_display_name().map_err(|e| e.to_string())?,
                o.team.id,
                if o.created_team { ", created the team" } else { "" },
                if o.created_conv { ", created the conversation" } else { "" },
            );
            Ok(())
        }
        Some("id") => {
            let name = args.get(1).ok_or("usage: kbcli id <name>")?;
            let li = match vault_args()? {
                Some(_) => Some(login().await?),
                None => None,
            };
            let (id, _) = identify_cli(name, li.as_ref()).await?;
            print_identity(&id);
            Ok(())
        }
        Some(cmd @ ("follow" | "unfollow")) => {
            let name = args.get(1).ok_or(format!("usage: kbcli {cmd} <name>"))?;
            let li = login().await?;
            let e = |e: kbcore::Error| e.to_string();
            let (id, mine) = identify_cli(name, Some(&li)).await?;
            let mine = mine.ok_or("no identity table of our own")?;
            let signer = kbcore::identify::Signer { me: &li.user, key: &li.keys.sig };
            let pin = li.user.eldest.clone();
            if cmd == "follow" {
                print_identity(&id);
                kbcore::identify::follow(&li.api, &li.merkle, &signer, pin.as_ref(), &id)
                    .await
                    .map_err(e)?;
                println!("now following {}", id.username);
            } else {
                kbcore::identify::unfollow(&li.api, &li.merkle, &signer, pin.as_ref(), &mine, &id.uid)
                    .await
                    .map_err(e)?;
                println!("no longer following {}", id.username);
            }
            Ok(())
        }
        Some("devices") => {
            let li = login().await?;
            let used = kbcore::devices::last_used_times(&li.api)
                .await
                .unwrap_or_default();
            for d in kbcore::devices::list(&li.user, &li.device_id, &used) {
                let state = match d.revoked {
                    Some(t) => format!("revoked {}", fmt_time(t * 1000)),
                    None => match d.last_used {
                        Some(t) => format!("last used {}", fmt_time(t * 1000)),
                        None => "active".into(),
                    },
                };
                println!(
                    "{}  {:<24} {:<8} added {}  {state}{}",
                    d.id,
                    d.name,
                    d.typ,
                    fmt_time(d.added * 1000),
                    if d.current { "  (this device)" } else { "" },
                );
            }
            Ok(())
        }
        Some("lks-recover") => {
            let (c, _) = app_client().await?;
            let r = lks_recover(&c).await;
            c.lock().await;
            r
        }
        Some("add-device") => {
            let usage = "usage: kbcli add-device [computer|phone]";
            let other = match args.get(1).map(String::as_str) {
                None | Some("computer") => kbcore::client::OtherDevice::Computer,
                Some("phone") => kbcore::client::OtherDevice::Phone,
                Some(_) => return Err(usage.into()),
            };
            let (c, _) = app_client().await?;
            let r = add_device(&c, other).await;
            c.lock().await;
            // Exit now: the runtime would wait for the blocking stdin read.
            match r {
                Ok(()) => std::process::exit(0),
                Err(err) => {
                    eprintln!("error: {err}");
                    std::process::exit(1)
                }
            }
        }
        Some("revoke") => {
            let want = args.get(1).ok_or("usage: kbcli revoke <device name or id>")?;
            let (c, _) = app_client().await?;
            let e = |e: kbcore::Error| e.to_string();
            let r = async {
                let dev = c
                    .devices()
                    .await
                    .map_err(e)?
                    .into_iter()
                    .find(|d| d.active && (d.id == *want || d.name == *want))
                    .ok_or("no such active device")?;
                println!("revoking {:?} ({}) and rotating the per-user key...", dev.name, dev.id);
                c.revoke_device(&dev.id).await.map_err(e)?;
                println!("revoked; the per-user key was rotated (and a new user EK published if our devices have device EKs)");
                Ok::<_, String>(())
            }
            .await;
            c.lock().await;
            r
        }
        Some("user") => {
            let name = args.get(1).ok_or("usage: kbcli user <name>")?;
            let api = Api::new().map_err(|e| e.to_string())?;
            let merkle = kbcore::merkle::Merkle::new(None);
            let u = user::load_user(&api, &merkle, UserRef::Name(name), None)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "sigchain verified, anchored in Merkle root {}",
                merkle.pin().seqno
            );
            print_user(&u);
            Ok(())
        }
        _ => Err(
            "usage: kbcli login | signup | paperkey | provision <name> | provision-device <name> [computer|phone] | add-device [computer|phone] | lks-recover | user <name> | id <name> | follow <name> | unfollow <name> | devices | revoke <device> | team <name | a,b> | inbox | read <conv> [n] | send [--explode <30s..7d>] <conv> <text> | upload <conv> <path> [title] | download <conv> <id> <out> [preview] | reply|edit <conv> <id> <text> | delete <conv> <id> (with KB_VAULT: also exploding) | react <conv> <id> <:emoji:> | older <conv> <id> [n] | typing <conv> on|off | watch | search <query> | newconv <a,b,...> | raw <endpoint> [k=v ...]"
                .into(),
        ),
    }
}

/// `kbcli lks-recover`: Keybase's copy of the key-storage secret for this device's own key,
/// else a paper key's.
async fn lks_recover(c: &kbcore::client::Client) -> Result<(), String> {
    use kbcore::client::LksSource as S;
    let e = |e: kbcore::Error| e.to_string();
    let src = match c.recover_key_storage(None).await {
        Ok(s) => s,
        Err(_) => {
            let phrase = read_input("KB_PAPERKEY", "paper key (used once, not stored)", true)?;
            c.recover_key_storage(Some(&phrase)).await.map_err(e)?
        }
    };
    println!(
        "{}",
        match src {
            S::Vault => "the vault already has the current key-storage secret",
            S::OwnKey => "key-storage secret recovered with this device's own key",
            S::PaperKey => "key-storage secret recovered with the paper key (not stored)",
        }
    );
    Ok(())
}

/// `kbcli add-device`: get the key-storage secret if needed, show our phrase, take the new
/// device's, confirm, add.
async fn add_device(c: &kbcore::client::Client, other: kbcore::client::OtherDevice) -> Result<(), String> {
    use kbcore::client::AddDeviceReadiness as R;
    let e = |e: kbcore::Error| e.to_string();
    if let R::NeedSecret { changed, random_password, fetch_failed } = c.add_device_readiness().await.map_err(e)? {
        if random_password {
            let why = if fetch_failed { kbcore::client::LKS_FETCH_FAILED } else { kbcore::client::NO_PASSWORD };
            return Err(format!("{why} (kbcli lks-recover repairs it)"));
        }
        if changed {
            eprintln!("Your Keybase password changed since rustkeybase last had it.");
        }
        let pw = read_input("KB_PASSWORD", "Keybase password (used once, not stored)", true)?;
        c.enter_keybase_password(&pw).await.map_err(e)?;
        eprintln!("password checked; the key-storage secret is kept in the vault");
    }
    let ad = c.start_add_device(other).await.map_err(e)?;
    let qr = kbcore::qr::QrCode::encode_with(ad.phrase().as_bytes(), kbcore::qr::Ecc::Low, 4, None)
        .ok_or("phrase too long for a QR code")?;
    println!("{}", qr.to_half_blocks(2));
    println!("On the new device, choose to log in with another device and type this secret phrase:\n\n    {}\n", ad.phrase());
    println!("Or type the secret phrase the new device shows here, then Enter:");
    let (tx, mut lines) = tokio::sync::mpsc::unbounded_channel::<Zeroizing<String>>();
    tokio::spawn(async move {
        use tokio::io::AsyncBufReadExt;
        let mut r = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(l)) = r.next_line().await {
            if tx.send(Zeroizing::new(l)).is_err() {
                return;
            }
        }
    });
    let hello = c.add_device_hello(&ad);
    tokio::pin!(hello);
    // Typed phrases: checked as the official prompt does (up to 10 attempts).
    let (mut tries, mut entered) = (0, false);
    let info = loop {
        tokio::select! {
            r = &mut hello => break r.map_err(e)?,
            Some(l) = lines.recv(), if !entered && tries < 10 => {
                if l.trim().is_empty() {
                    continue;
                }
                tries += 1;
                match ad.enter_phrase(&l).await {
                    Ok(()) => {
                        entered = true;
                        eprintln!("phrase accepted; connecting…");
                    }
                    Err(err) => eprintln!("{}", err.to_string().trim_start_matches("login: ")),
                }
            }
        }
    };
    let kind = if info.typ == "mobile" { "phone" } else { "computer" };
    println!("Add device {:?} ({kind})?", info.name);
    let yes = match std::env::var("KB_CONFIRM") {
        Ok(v) => v == "yes",
        Err(_) => {
            eprint!("[y/N]: ");
            lines.recv().await.is_some_and(|l| matches!(l.trim(), "y" | "Y" | "yes"))
        }
    };
    if !yes {
        let _ = c.add_device_finish(&ad, false).await;
        return Err("not added".into());
    }
    println!("adding {:?}…", info.name);
    c.add_device_finish(&ad, true).await.map_err(e)?;
    println!("added {:?} ({kind}); it is on your sigchain", info.name);
    Ok(())
}

/// `--public` was given: conversation lookups select public conversations (and only those).
static PUBLIC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn public_wanted() -> bool {
    PUBLIC.load(std::sync::atomic::Ordering::Relaxed)
}

/// Remove the global `--public` option, which must come before the command: arguments after
/// the command (message text, captions) are never taken as options.
fn take_public(args: &mut Vec<String>) -> bool {
    let public = args.first().is_some_and(|a| a == "--public");
    if public {
        args.remove(0);
    }
    public
}

/// The one conversation matched, refusing none and several.
fn single<T>(mut found: Vec<T>, want: &str) -> Result<T, String> {
    match found.len() {
        1 => Ok(found.remove(0)),
        0 if public_wanted() => Err(format!("no public conversation {want:?}")),
        0 => Err(format!(
            "no private conversation {want:?} (public ones need --public)"
        )),
        n => Err(format!(
            "{want:?} matches {n} conversations: use a longer id prefix"
        )),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if take_public(&mut args) {
        PUBLIC.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::take_public;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn public_is_a_global_option_only() {
        let mut a = args(&["--public", "say", "c", "hi"]);
        assert!(take_public(&mut a));
        assert_eq!(a, args(&["say", "c", "hi"]));
        // Message text and captions stay verbatim.
        for cmd in [
            &["say", "c", "--public"][..],
            &["send", "c", "--public"],
            &["reply", "c", "3", "--public"],
            &["edit", "c", "3", "--public"],
            &["upload", "c", "/tmp/f", "--public"],
        ] {
            let mut a = args(cmd);
            assert!(!take_public(&mut a));
            assert_eq!(a, args(cmd));
        }
    }
}
