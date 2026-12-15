//! A minimal DNS TXT lookup for DNS proofs (identify.md §3): the system's nameservers from
//! `/etc/resolv.conf`, then Google's public resolvers, as Go's `runDNSTXTQuery` falls back to.
//! UDP with a TCP retry for truncated answers; answers are not DNSSEC-validated (neither are
//! Go's), the proof's signature is what is checked.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TIMEOUT: Duration = Duration::from_secs(5);
const TYPE_TXT: u16 = 16;

fn nameservers() -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver"))
                .then(|| w.next())
                .flatten()
                .and_then(|a| a.split('%').next()?.parse().ok())
        })
        .collect();
    for p in ["8.8.8.8", "2001:4860:4860::8888"] {
        let ip: IpAddr = p.parse().unwrap();
        if !v.contains(&ip) {
            v.push(ip);
        }
    }
    v
}

/// Encode a TXT query for `name`.
fn query(id: u16, name: &str) -> Result<Vec<u8>, String> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD; 1 question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("bad domain name {name:?}"));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&TYPE_TXT.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Ok(q)
}

/// Skip a (possibly compressed) name at `i`; returns the offset after it.
fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *m.get(i)? as usize;
        match l {
            0 => return Some(i + 1),
            l if l & 0xc0 == 0xc0 => {
                m.get(i + 1)?;
                return Some(i + 2);
            }
            l if l & 0xc0 == 0 => i += 1 + l,
            _ => return None,
        }
    }
}

fn u16_at(m: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]))
}

enum Reply {
    Records(Vec<String>),
    Truncated,
}

/// Parse a reply to query `id`: the TXT records (each record's strings concatenated, like Go's
/// `net.LookupTXT`). NXDOMAIN is an empty answer; other errors are failures.
fn parse_reply(m: &[u8], id: u16) -> Result<Reply, String> {
    let bad = || "malformed DNS reply".to_string();
    if m.len() < 12 || u16_at(m, 0) != Some(id) || m[2] & 0x80 == 0 {
        return Err(bad());
    }
    if m[2] & 0x02 != 0 {
        return Ok(Reply::Truncated);
    }
    match m[3] & 0x0f {
        0 => {}
        3 => return Ok(Reply::Records(Vec::new())),
        rc => return Err(format!("DNS error rcode {rc}")),
    }
    let qd = u16_at(m, 4).ok_or_else(bad)?;
    let an = u16_at(m, 6).ok_or_else(bad)?;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(m, i).ok_or_else(bad)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(m, i).ok_or_else(bad)?;
        let typ = u16_at(m, i).ok_or_else(bad)?;
        let len = u16_at(m, i + 8).ok_or_else(bad)? as usize;
        let rdata = m.get(i + 10..i + 10 + len).ok_or_else(bad)?;
        i += 10 + len;
        if typ != TYPE_TXT {
            continue;
        }
        let mut s = Vec::new();
        let mut j = 0;
        while j < rdata.len() {
            let l = rdata[j] as usize;
            s.extend_from_slice(rdata.get(j + 1..j + 1 + l).ok_or_else(bad)?);
            j += 1 + l;
        }
        out.push(String::from_utf8_lossy(&s).into_owned());
    }
    Ok(Reply::Records(out))
}

async fn ask_udp(server: SocketAddr, q: &[u8], id: u16) -> Result<Reply, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| e.to_string())?;
    sock.connect(server).await.map_err(|e| e.to_string())?;
    sock.send(q).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        // Ignore stray datagrams with another id.
        if n >= 2 && u16_at(&buf, 0) == Some(id) {
            return parse_reply(&buf[..n], id);
        }
    }
}

async fn ask_tcp(server: SocketAddr, q: &[u8], id: u16) -> Result<Reply, String> {
    let mut s = tokio::net::TcpStream::connect(server)
        .await
        .map_err(|e| e.to_string())?;
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(q);
    s.write_all(&msg).await.map_err(|e| e.to_string())?;
    let len = s.read_u16().await.map_err(|e| e.to_string())? as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    parse_reply(&buf, id)
}

async fn ask(server: IpAddr, name: &str) -> Result<Vec<String>, String> {
    let id = u16::from_be_bytes(crate::crypto::random_bytes::<2>());
    let q = query(id, name)?;
    let addr = SocketAddr::new(server, 53);
    let r = tokio::time::timeout(TIMEOUT, ask_udp(addr, &q, id))
        .await
        .map_err(|_| "timeout".to_string())??;
    match r {
        Reply::Records(v) => Ok(v),
        Reply::Truncated => match tokio::time::timeout(TIMEOUT, ask_tcp(addr, &q, id))
            .await
            .map_err(|_| "timeout".to_string())??
        {
            Reply::Records(v) => Ok(v),
            Reply::Truncated => Err("truncated reply over TCP".into()),
        },
    }
}

/// TXT records of `name`, trying each nameserver in turn.
pub async fn lookup_txt(name: &str) -> Result<Vec<String>, String> {
    let mut last = String::from("no nameservers");
    for ns in nameservers() {
        match ask(ns, name).await {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
    }
    Err(format!("failed to lookup DNS: {name} ({last})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_txt_reply() {
        let id = 0x1234;
        let mut m = query(id, "_keybase.example.com").unwrap();
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 2; // two answers
        // answer 1: compressed name, TXT, two strings
        m.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 8]);
        m.extend_from_slice(&[3, b'a', b'b', b'c', 3, b'd', b'e', b'f']);
        // answer 2: CNAME (ignored)
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        match parse_reply(&m, id).unwrap() {
            Reply::Records(v) => assert_eq!(v, vec!["abcdef".to_string()]),
            Reply::Truncated => panic!(),
        }
        assert!(parse_reply(&m, id + 1).is_err());
        m[3] = 0x83;
        assert!(matches!(parse_reply(&m, id), Ok(Reply::Records(v)) if v.is_empty()));
        m[3] = 0x82;
        assert!(parse_reply(&m, id).is_err());
    }
}
