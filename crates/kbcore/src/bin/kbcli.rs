//! Dev/test CLI for live end-to-end checks without the GUI.
//!
//!   kbcli login [--ephemeral]   username/paper key from KB_USER / KB_PAPERKEY, else stdin (two lines)
//!   kbcli user <name>           load and verify another user's sigchain
//!   kbcli team <name | a,b>     load and verify a team (implicit if it has a comma), derive its chat key
//!   kbcli inbox                 list chat conversations (verified names)
//!   kbcli read <conv> [n]       decrypt and verify the newest n messages (conv: id prefix or name)
//!   kbcli send <conv> <text> [outbox hex]  send a text message (same outbox id = retry)
//!   kbcli mark-read <conv>      mark everything read
//!   kbcli watch                 print pushed messages (reconnects on its own)
//!   kbcli raw <endpoint> [k=v]  authenticated GET, prints the JSON reply (dev aid)

use kbcore::api::Api;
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

async fn login() -> Result<kbcore::client::LoggedIn, String> {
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
                &id,
                Some((&self.li.user, &self.li.puks)),
                &user::Direct {
                    api: &self.li.api,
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
                && let Ok(u) = user::load_user(&self.li.api, UserRef::Uid(&uid), None).await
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
    async fn find(&mut self, want: &str) -> Result<chat::Conversation, String> {
        let convs = chat::get_inbox(&self.rpc, &[])
            .await
            .map_err(|e| e.to_string())?;
        for conv in convs {
            if conv.id_hex().starts_with(want) || self.name(&conv).await == want {
                return Ok(conv);
            }
        }
        Err("no such conversation".into())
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

async fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("login") => {
            // Only the ephemeral path exists for now: nothing is written to disk.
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
            let pins = user::Direct { api: &li.api, pins: &pins };
            let t = if name.contains(',') {
                kbcore::team::load_implicit(&li.api, name, me, &pins).await
            } else {
                kbcore::team::load_by_name(&li.api, name, me, &pins).await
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
            for conv in &convs {
                let name = c.name(conv).await;
                let unread = if conv.unread() { " *unread*" } else { "" };
                println!("{}  {name}  (max msg {}){unread}", &conv.id_hex()[..16], conv.max_msgid);
            }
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
                let edited = if m.edited { " (edited)" } else { "" };
                let text = m.text.unwrap_or_else(|e| format!("<unable to decrypt: {e}>"));
                println!("#{:<4} {} {} [{}]: {text}{edited}", m.id, fmt_time(m.ctime), m.sender, m.device);
                for (emoji, who) in &m.reactions {
                    println!("        {emoji} by {}", who.join(", "));
                }
                for w in &m.warnings {
                    println!("        warning: {w}");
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
            let (page, _) = chat::get_thread(&c.rpc, &conv.id, 50, None).await.map_err(|e| e.to_string())?;
            let recent = c.unbox_all(&conv, &page).await?;
            let cx = chat::SendCtx {
                conv: &conv,
                team: c.teams.get(&hex::encode(&conv.tlfid)),
                me: &c.li.user,
                device_id: &c.li.device_id,
                signer: &c.li.paper.sig,
                users: &c.users,
            };
            let item = chat::send(&c.rpc, &c.li.api, &cx, &recent, &outbox, chat::MT_TEXT, chat::text_body(text))
                .await
                .map_err(|e| e.to_string())?;
            println!("sent message #{} (outbox id {})", item.id, hex::encode(&outbox));
            Ok(())
        }
        Some("mark-read") => {
            let want = args.get(1).ok_or("usage: kbcli mark-read <conv>")?;
            let mut c = Chat::connect().await?;
            let conv = c.find(want).await?;
            chat::mark_as_read(&c.rpc, &conv.id, conv.max_msgid).await.map_err(|e| e.to_string())?;
            println!("marked read up to #{}", conv.max_msgid);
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
        Some("user") => {
            let name = args.get(1).ok_or("usage: kbcli user <name>")?;
            let api = Api::new().map_err(|e| e.to_string())?;
            let u = user::load_user(&api, UserRef::Name(name), None)
                .await
                .map_err(|e| e.to_string())?;
            println!("sigchain verified");
            print_user(&u);
            Ok(())
        }
        _ => Err(
            "usage: kbcli login | user <name> | team <name | a,b> | inbox | read <conv> [n] | send <conv> <text> | watch | raw <endpoint> [k=v ...]"
                .into(),
        ),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
