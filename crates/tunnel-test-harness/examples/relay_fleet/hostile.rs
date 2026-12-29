//! Exits that hold a valid certificate and do their worst with it.
//!
//! Each one joins like a real exit and then tries to cost the relay memory or
//! processor time.  They speak the wire protocol themselves, because a real
//! exit cannot be made to do this.

use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::MissedTickBehavior,
};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        protocol::frame::{
            Frame,
            coding::{Data, OpCode},
        },
    },
};
use tunnel_protocol::{
    ControlMessage, Hello, MAX_FRAME_LEN, ServiceAdvertisement, decode_control, encode_control,
};
use uuid::Uuid;

use crate::{Arguments, Exit, Failure, Kind, exits::Counts};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

const CONTROL_LIMIT: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    /// Nothing but answers to pings, to compare with.
    Still,
    /// On both sockets a message one byte short of the limit that never ends,
    /// and on the data socket one more frame that never ends.
    Holds,
    /// The unfinished frame grows by one byte in each of many small writes.
    Drips,
    /// A ping every few milliseconds, so that the relay never finds it quiet.
    Wakes,
    /// Pings whose answers nobody reads.
    Deaf,
    /// Joins, leaves without a word and joins again.
    Churns,
    /// New QUIC keys again and again, over HTTP/3.
    Keys,
}

impl std::str::FromStr for Mode {
    type Err = Failure;

    fn from_str(text: &str) -> Result<Self, Failure> {
        Ok(match text {
            "still" => Self::Still,
            "holds" => Self::Holds,
            "drips" => Self::Drips,
            "wakes" => Self::Wakes,
            "deaf" => Self::Deaf,
            "churns" => Self::Churns,
            "keys" => Self::Keys,
            _ => return Err(format!("no such mode: {text}").into()),
        })
    }
}

struct Own {
    device: Uuid,
    service: Uuid,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
}

impl Own {
    async fn open(&self, role: &str, ticket: Option<&str>) -> Result<Socket, Failure> {
        let mut request =
            format!("wss://127.0.0.1:{}/v1/tunnel/{role}", self.port).into_client_request()?;
        let headers = request.headers_mut();
        headers.insert(
            "sec-websocket-protocol",
            format!("agent-tunnel.{role}.v1").parse()?,
        );
        if let Some(ticket) = ticket {
            headers.insert("authorization", format!("Bearer {ticket}").parse()?);
        }
        let mut tls = (*self.tls).clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = Connector::Rustls(Arc::new(tls));
        let (socket, _) = connect_async_tls_with_config(request, None, true, Some(tls)).await?;
        Ok(socket)
    }

    /// Join, and give back both sockets.
    async fn join(&self) -> Result<(Socket, Socket), Failure> {
        let mut control = self.open("control", None).await?;
        let mut hello = Hello::new(Uuid::new_v4().to_string(), self.device.to_string(), 1, 0);
        hello.features = ["m1-control-data", "authorization-challenge", "echo"]
            .map(str::to_owned)
            .to_vec();
        hello.services = vec![ServiceAdvertisement::new(
            self.service.to_string(),
            "http-forward",
            "1",
            ["echo", "data", "fin", "ack"],
        )];
        let hello = String::from_utf8(encode_control(&ControlMessage::Hello(hello))?)?;
        control.send(Message::Text(hello.into())).await?;
        let mut data = None;
        loop {
            let Some(message) = control.next().await else {
                return Err("closed before it was in".into());
            };
            let Message::Text(text) = message? else {
                continue;
            };
            match decode_control(text.as_bytes())? {
                ControlMessage::Welcome(welcome) => {
                    data = Some(self.open("data", Some(&welcome.attachment_ticket)).await?);
                }
                ControlMessage::DataReady(_) => {
                    return Ok((control, data.ok_or("ready without a data socket")?));
                }
                _ => {}
            }
        }
    }
}

/// The first part of a message that has `length` bytes so far and goes on.
fn unfinished(kind: Data, length: usize) -> Message {
    Message::Frame(Frame::message(
        vec![b' '; length],
        OpCode::Data(kind),
        false,
    ))
}

/// The head of a frame that says it has `length` bytes, masked with zeros.
fn head(length: usize) -> Vec<u8> {
    let mut head = vec![0, 0x80 | 127];
    head.extend_from_slice(&(length as u64).to_be_bytes());
    head.extend_from_slice(&[0; 4]);
    head
}

/// Answer pings on the control socket until it ends.
async fn answer(control: &mut Socket) -> Failure {
    while let Some(message) = control.next().await {
        if let Err(error) = message {
            return error.into();
        }
    }
    "the relay closed the control socket".into()
}

async fn write_all<S: AsyncWrite + AsyncRead + Unpin>(
    socket: &mut WebSocketStream<S>,
    bytes: &[u8],
) -> Result<(), Failure> {
    socket.get_mut().write_all(bytes).await?;
    Ok(socket.get_mut().flush().await?)
}

/// Do it until the relay ends the session.
async fn misbehave(
    mode: Mode,
    every: Duration,
    (mut control, mut data): (Socket, Socket),
) -> Result<(), Failure> {
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    match mode {
        Mode::Holds | Mode::Drips => {
            // A ping may come between the parts of a message, so the control
            // socket stays alive.
            let part = unfinished(Data::Text, CONTROL_LIMIT - 1);
            control.send(part).await?;
            data.send(unfinished(Data::Binary, MAX_FRAME_LEN - 1))
                .await?;
            write_all(&mut data, &head(MAX_FRAME_LEN)).await?;
            if mode == Mode::Holds {
                write_all(&mut data, &vec![0; MAX_FRAME_LEN - 1]).await?;
                return Err(answer(&mut control).await);
            }
            let drip = async {
                for _ in 1..MAX_FRAME_LEN {
                    ticks.tick().await;
                    write_all(&mut data, &[0]).await?;
                }
                std::future::pending::<Result<(), Failure>>().await
            };
            tokio::select! {
                error = answer(&mut control) => Err(error),
                ended = drip => ended,
            }
        }
        Mode::Wakes => {
            let wake = async {
                loop {
                    tokio::select! {
                        _ = ticks.tick() => data.send(Message::Ping(vec![0; 125].into())).await?,
                        read = data.next() => {
                            read.ok_or("the relay closed the data socket")??;
                        }
                    }
                }
            };
            tokio::select! {
                error = answer(&mut control) => Err(error),
                ended = wake => ended,
            }
        }
        Mode::Deaf => {
            let shout = async {
                loop {
                    ticks.tick().await;
                    // Many in one write; no answer is ever read.
                    for _ in 0..64 {
                        data.feed(Message::Ping(vec![0; 125].into())).await?;
                    }
                    data.flush().await?;
                }
            };
            tokio::select! {
                error = answer(&mut control) => Err(error),
                ended = shout => ended,
            }
        }
        Mode::Still | Mode::Churns | Mode::Keys => {
            let quiet = async { while let Some(Ok(_)) = data.next().await {} };
            tokio::select! {
                error = answer(&mut control) => Err(error),
                () = quiet => Err("the relay closed the data socket".into()),
                () = tokio::time::sleep(every), if mode == Mode::Churns => Ok(()),
            }
        }
    }
}

/// A QUIC connection that only ever asks for new keys.
async fn keys(own: &Own, every: Duration, counts: &Counts) -> Result<(), Failure> {
    let mut tls = (*own.tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into())?;
    let config = quinn::ClientConfig::new(Arc::new(crypto));
    let connection = endpoint
        .connect_with(config, ([127, 0, 0, 1], own.port).into(), "localhost")?
        .await?;
    counts.is_in(true);
    // The three streams that HTTP/3 begins with, so that the relay keeps it.
    let mut stream = connection.open_uni().await?;
    stream.write_all(&[0, 4, 0]).await?;
    let mut ticks = tokio::time::interval(every);
    let ended = loop {
        tokio::select! {
            _ = ticks.tick() => {
                connection.force_key_update();
                // An unknown kind of frame, which HTTP/3 has to pass over.
                stream.write_all(&[33, 1, 0]).await?;
            }
            ended = connection.closed() => break ended,
        }
    };
    counts.is_in(false);
    Err(ended.into())
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let mode: Mode = arguments.get("mode", Mode::Still)?;
    let (from, count) = (arguments.get("from", 0)?, arguments.get("count", 100)?);
    let rate: u32 = arguments.get("rate", 100)?;
    let every = Duration::from_millis(arguments.get("every", 10)?);
    let fleet = arguments.fleet()?;
    let ca = std::fs::read(arguments.directory.join("device-server-ca.pem"))?;
    let counts = Arc::new(Counts::default());
    counts.clone().tell();
    let mut ticks = tokio::time::interval(Duration::from_secs(1) / rate.max(1));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    for exit in arguments.exits(Kind::WebSocket, from, count)? {
        let Exit::Own {
            device,
            service,
            certificate,
            key,
        } = exit?
        else {
            return Err("a hostile exit needs a certificate".into());
        };
        let own = Own {
            device,
            service,
            port: fleet.device_port,
            tls: tunnel_transport::load_client_config_from_pem(
                certificate.as_bytes(),
                key.as_bytes(),
                &ca,
            )?,
        };
        ticks.tick().await;
        let counts = counts.clone();
        tokio::spawn(async move {
            loop {
                let ended = if mode == Mode::Keys {
                    keys(&own, every, &counts).await
                } else {
                    match own.join().await {
                        Ok(sockets) => {
                            counts.is_in(true);
                            let ended = misbehave(mode, every, sockets).await;
                            counts.is_in(false);
                            ended
                        }
                        Err(error) => Err(error),
                    }
                };
                if let Err(error) = ended {
                    if counts.notes.fetch_add(1, Ordering::Relaxed) < 1_000 {
                        eprintln!("hostile: {error}");
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        });
    }
    std::future::pending().await
}
