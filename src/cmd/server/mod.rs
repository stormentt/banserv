use crate::messages::BanRequest;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use prost::Message;
use tokio::{net::UdpSocket, sync::mpsc};

const HMAC_LENGTH: usize = blake3::OUT_LEN;

pub struct StartServerArgs {
    pub listen_addr: SocketAddr,
    pub hmac_key: [u8; 32],
}

struct ServerCtx {
    pub sock: Arc<UdpSocket>,
    pub hmac_key: [u8; 32],
}

pub async fn start_server(args: &StartServerArgs) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(args.listen_addr).await?;
    let sock = Arc::new(sock);

    let (tx, rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(1_000);

    let (_stop_tx, mut stop_rx) = mpsc::channel::<()>(1);

    let send_sock = sock.clone();
    let send_ctx = ServerCtx {
        sock: send_sock,
        hmac_key: args.hmac_key,
    };
    tokio::spawn(async move { handle_send(send_ctx, rx).await });

    let recv_sock = sock.clone();
    let recv_ctx = ServerCtx {
        sock: recv_sock,
        hmac_key: args.hmac_key,
    };
    tokio::spawn(async move { handle_recv(recv_ctx, tx).await });

    stop_rx.recv().await;

    Ok(())
}

async fn handle_send(
    ctx: ServerCtx,
    mut rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
) -> anyhow::Result<()> {
    while let Some((bytes, addr)) = rx.recv().await {
        let len = ctx.sock.send_to(&bytes, &addr).await?;
        println!("sent {:?} bytes to {:?}", len, addr);
    }
    Ok(())
}

async fn handle_recv(
    ctx: ServerCtx,
    _tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
) -> anyhow::Result<()> {
    let mut seen_nonces = HashMap::<u32, ()>::default();

    let mut buf = [0; 1024];
    loop {
        let (len, _addr) = ctx.sock.recv_from(&mut buf).await?;
        if len < HMAC_LENGTH {
            continue;
        }

        let message_mac = &buf[0..HMAC_LENGTH];
        let message_mac = blake3::Hash::from_slice(message_mac)?;

        let message_contents = &buf[HMAC_LENGTH..len];
        let computed_mac = blake3::keyed_hash(&ctx.hmac_key, message_contents);

        if message_mac != computed_mac {
            continue;
        }

        let ban_request = match BanRequest::decode(message_contents) {
            Ok(ban_request) => ban_request,
            Err(_) => continue,
        };
        if seen_nonces.contains_key(&ban_request.nonce) {
            continue;
        }

        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if now.abs_diff(ban_request.timestamp) > 15 {
            continue;
        }

        println!("ban ip {}", ban_request.ip_address);
        seen_nonces.insert(ban_request.nonce, ());
    }
}
