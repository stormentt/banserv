use crate::messages::BanRequest;

use std::{collections::HashMap, net::SocketAddr};

use jiff::{SignedDuration, Timestamp, Unit};
use prost::Message;
use tokio::net::UdpSocket;

const HMAC_LENGTH: usize = blake3::OUT_LEN;

pub struct StartServerArgs {
    pub listen_addr: SocketAddr,
    pub hmac_key: [u8; 32],
}

pub async fn start_server(args: &StartServerArgs) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(args.listen_addr).await?;
    handle_recv(sock, args.hmac_key).await
}

async fn handle_recv(sock: UdpSocket, hmac_key: [u8; 32]) -> anyhow::Result<()> {
    let mut seen_timestamps = HashMap::<Timestamp, ()>::default();
    let mut buf = [0; 128];
    loop {
        let (len, _) = sock.recv_from(&mut buf).await?;
        if len < HMAC_LENGTH + 1 {
            continue;
        }

        let message_mac = &buf[0..HMAC_LENGTH];
        let message_mac = blake3::Hash::from_slice(message_mac)?;

        let message_contents = &buf[HMAC_LENGTH..len];
        let computed_mac = blake3::keyed_hash(&hmac_key, message_contents);

        if message_mac != computed_mac {
            continue;
        }

        let ban_request = match BanRequest::decode(message_contents) {
            Ok(ban_request) => ban_request,
            Err(_) => continue,
        };

        let now = Timestamp::now();
        let request_timestamp: Timestamp = match ban_request.timestamp.parse() {
            Ok(ts) => ts,
            Err(_) => continue,
        };

        if request_timestamp > now {
            continue;
        }
        if now.duration_since(request_timestamp) > SignedDuration::new(15, 0) {
            continue;
        }
        if seen_timestamps.contains_key(&request_timestamp) {
            continue;
        }

        let now = Timestamp::now().round(Unit::Second)?;
        println!("{} ban {}", now, ban_request.ip_address);
        seen_timestamps.insert(request_timestamp, ());
    }
}
