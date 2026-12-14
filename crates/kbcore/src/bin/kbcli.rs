//! Dev/test CLI for live end-to-end checks without the GUI.
//!
//!   kbcli login [--ephemeral]   username/paper key from KB_USER / KB_PAPERKEY, else stdin (two lines)
//!   kbcli user <name>           load and verify another user's sigchain

use kbcore::api::Api;
use kbcore::user::{self, UserRef};
use std::io::BufRead;
use std::process::ExitCode;

fn read_input(var: &str, prompt: &str) -> Result<String, String> {
    if let Ok(v) = std::env::var(var) {
        return Ok(v);
    }
    eprint!("{prompt}: ");
    let mut s = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut s)
        .map_err(|e| e.to_string())?;
    Ok(s.trim().to_string())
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

async fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("login") => {
            // Only the ephemeral path exists for now: nothing is written to disk.
            let username = read_input("KB_USER", "username")?;
            let phrase = zeroize::Zeroizing::new(read_input("KB_PAPERKEY", "paper key")?);
            let li = kbcore::client::login_paper_key(&username, &phrase)
                .await
                .map_err(|e| e.to_string())?;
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
        _ => Err("usage: kbcli login [--ephemeral] | kbcli user <name>".into()),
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
