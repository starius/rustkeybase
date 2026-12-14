//! Dev/test CLI for live end-to-end checks without the GUI.
//!
//!   kbcli login [--ephemeral]   username/paper key from KB_USER / KB_PAPERKEY, else stdin (two lines)
//!   kbcli user <name>           load and verify another user's sigchain
//!   kbcli team <name | a,b>     load and verify a team (implicit if it has a comma), derive its chat key
//!   kbcli raw <endpoint> [k=v]  authenticated GET, prints the JSON reply (dev aid)

use kbcore::api::Api;
use kbcore::user::{self, UserRef};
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
            "usage: kbcli login | user <name> | team <name | a,b> | raw <endpoint> [k=v ...]"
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
