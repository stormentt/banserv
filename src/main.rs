use anyhow::anyhow;
use base64::prelude::*;
use clap::{Parser, Subcommand};
use prost::Message;
use rand::Rng;
use serde::Deserialize;
use std::{
    fs, net::{IpAddr, SocketAddr}, time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::UdpSocket;

mod cmd;
pub mod messages;

#[derive(Parser)]
#[command()]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    GenerateHMACKey,
    Ban {
        #[arg(long)]
        ip_address: String,
    },
    Debug {
        #[command(subcommand)]
        command: DebugCommands,
    },
}

#[derive(Subcommand)]
enum DebugCommands {
    Send,
}

#[derive(Deserialize)]
struct Config {
    hmac_key: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let config = {
        let config_toml = fs::read_to_string("config.toml")?;
        let config: Config = toml::from_str(config_toml.as_str())?;
        config
    };

    let hmac_key = {
        let hmac_key = BASE64_STANDARD.decode(config.hmac_key)?;
        if hmac_key.len() != blake3::KEY_LEN {
            return Err(anyhow!(
                "invalid hmac_key len, must decode to {} bytes",
                blake3::KEY_LEN
            ));
        }

        let mut key = [0u8; 32];
        key.copy_from_slice(&hmac_key[0..blake3::KEY_LEN]);

        key
    };

    match &cli.command {
        None => {
            let args = cmd::server::StartServerArgs {
                listen_addr: "127.0.0.1:9999".parse::<SocketAddr>()?,
                hmac_key,
            };

            cmd::server::start_server(&args).await?;
        }
        Some(subcmd) => match subcmd {
            Commands::GenerateHMACKey => {
                let mut key = [0u8; blake3::KEY_LEN];
                rand::rng().fill_bytes(&mut key);
                let key_b64 = BASE64_STANDARD.encode(key);
                println!("{}", key_b64);
            }
            Commands::Ban { ip_address } => {
                let ip_address = ip_address.parse::<IpAddr>()?;
                let ban_request = messages::BanRequest {
                    nonce: rand::random(),
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                    ip_address: ip_address.to_string(),
                };
                let ban_request = ban_request.encode_to_vec();

                let message_hmac = blake3::keyed_hash(&hmac_key, ban_request.as_slice());
                let message_hmac = message_hmac.as_slice();

                let mut packet = Vec::<u8>::new();
                packet.extend_from_slice(message_hmac);
                packet.extend_from_slice(ban_request.as_slice());

                let remote_addr = "127.0.0.1:9999".parse::<SocketAddr>()?;
                let sock = UdpSocket::bind("0.0.0.0:0".parse::<SocketAddr>()?).await?;
                sock.connect(remote_addr).await?;
                sock.send(&packet).await?;
            }
            Commands::Debug { command } => match command {
                DebugCommands::Send => {
                    let ban_request = messages::BanRequest {
                        nonce: 1u32,
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                        ip_address: String::from("4.4.4.4"),
                    };
                    let ban_request = ban_request.encode_to_vec();

                    let message_hmac = blake3::keyed_hash(&hmac_key, ban_request.as_slice());
                    let message_hmac = message_hmac.as_slice();

                    let mut packet = Vec::<u8>::new();
                    packet.extend_from_slice(message_hmac);
                    packet.extend_from_slice(ban_request.as_slice());

                    let remote_addr = "127.0.0.1:9999".parse::<SocketAddr>()?;
                    let sock = UdpSocket::bind("0.0.0.0:0".parse::<SocketAddr>()?).await?;
                    sock.connect(remote_addr).await?;
                    let len = sock.send(&packet).await?;
                    println!("sent {} bytes", len)
                }
            },
        },
    }

    Ok(())
}
