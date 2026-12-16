//! Loopback-only protocol fixtures: capture the real API request and return scripted JSON.

use crate::api::Api;
use serde_json::Value;
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) struct Request {
    pub method: String,
    pub target: String,
    pub headers: HashMap<String, String>,
    pub body: String,
}

pub(crate) async fn serve(replies: Vec<Value>) -> (Api, tokio::task::JoinHandle<Vec<Request>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Api::for_test(format!("http://{}/_/api/1.0/", listener.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let mut captured = Vec::new();
        for reply in replies {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut input = Vec::new();
            let head_end = loop {
                if let Some(i) = input.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
                let mut chunk = [0; 1024];
                let n = socket.read(&mut chunk).await.unwrap();
                assert!(n > 0 && input.len() < 64 * 1024, "invalid fixture request");
                input.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8(input[..head_end].to_vec()).unwrap();
            let mut lines = head.lines();
            let request_line: Vec<_> = lines.next().unwrap().split_whitespace().collect();
            let headers: HashMap<_, _> = lines.filter_map(|line| {
                line.split_once(':').map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_string()))
            }).collect();
            let length = headers.get("content-length").map_or(0, |v| v.parse::<usize>().unwrap());
            assert!(length < 64 * 1024);
            while input.len() < head_end + length {
                let mut chunk = [0; 1024];
                let n = socket.read(&mut chunk).await.unwrap();
                assert!(n > 0, "truncated fixture request");
                input.extend_from_slice(&chunk[..n]);
            }
            captured.push(Request {
                method: request_line[0].into(),
                target: request_line[1].into(),
                headers,
                body: String::from_utf8(input[head_end..head_end + length].to_vec()).unwrap(),
            });
            let body = reply.to_string();
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
        captured
    });
    (api, server)
}
