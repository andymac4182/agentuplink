//! `tunnel-exit-node forward`: a port on this computer that leads through a
//! device of one's own (docs/connect.md).

use std::{
    collections::HashMap, ffi::OsString, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::mpsc,
};
use tunnel_connector::{Protocol, Target};
use tunnel_exit_node::connector::{
    Event, ForwardError, ForwardOptions, Forwarder, Observer, SignIn,
};

use crate::{
    Cause, CliError,
    connector_command::{config_error, text, variable},
    join_command::home,
};

/// Programs on this computer that share one UDP port.
const MAX_ASSOCIATIONS: usize = 64;
const UDP_QUEUE: usize = 64;
/// As long as the device waits.
const UDP_IDLE: Duration = Duration::from_secs(2 * 60);

#[derive(Clone, Debug, Eq, PartialEq)]
enum What {
    Listen(SocketAddr, Target),
    Stdio(Target),
    PrintToken,
    SignOut,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Action {
    address: String,
    connect_to: Option<(Option<String>, u16)>,
    what: What,
}

pub(crate) fn parse(args: &[OsString]) -> Result<Action, CliError> {
    let usage = |text: &str| CliError::usage(format!("forward {text}"));
    let (mut address, mut to, mut listen, mut relay) = (None, None, None, None);
    let (mut udp, mut stdio, mut token, mut sign_out) = (false, false, false, false);
    let mut words = args.iter().map(|word| {
        word.to_str()
            .ok_or_else(|| CliError::usage("arguments must be valid UTF-8"))
    });
    while let Some(word) = words.next().transpose()? {
        let slot = match word {
            "--udp" => {
                udp = true;
                continue;
            }
            "--stdio" => {
                stdio = true;
                continue;
            }
            "--print-token" => {
                token = true;
                continue;
            }
            "--sign-out" => {
                sign_out = true;
                continue;
            }
            "--to" => &mut to,
            "--listen" => &mut listen,
            "--connect-to" => &mut relay,
            _ if word.starts_with('-') => return Err(usage(&format!("does not know {word}"))),
            _ => {
                if address.replace(word).is_some() {
                    return Err(usage("takes one address"));
                }
                continue;
            }
        };
        let value = words
            .next()
            .transpose()?
            .ok_or_else(|| usage(&format!("{word} needs a value")))?;
        *slot = Some(value);
    }
    let address = address.ok_or_else(|| usage("needs a device's address"))?;
    let protocol = if udp { Protocol::Udp } else { Protocol::Tcp };
    let target = to
        .map(|to| Target::parse(protocol, to).map_err(|error| usage(&format!("--to: {error}"))))
        .transpose()?;
    let connect_to = relay
        .map(|relay| {
            let (host, port) = match relay.rsplit_once(':') {
                Some((host, port)) if !host.is_empty() => (Some(host.to_owned()), port),
                Some(_) => return Err(()),
                None => (None, relay),
            };
            Ok((host, port.parse().map_err(|_| ())?))
        })
        .transpose()
        .map_err(|()| usage("--connect-to is a port, or a host and a port"))?;
    if udp && (stdio || connect_to.is_some()) {
        return Err(usage("--udp goes without --stdio and --connect-to"));
    }
    let what = match (target, stdio, token, sign_out) {
        (None, false, true, false) if listen.is_none() => What::PrintToken,
        (None, false, false, true) if listen.is_none() => What::SignOut,
        (Some(target), true, false, false) if listen.is_none() => What::Stdio(target),
        (Some(target), false, false, false) => {
            let listen = listen.map_or(Ok(([127, 0, 0, 1], target.port).into()), |listen| {
                listen
                    .parse::<u16>()
                    .map(|port| ([127, 0, 0, 1], port).into())
                    .or_else(|_| listen.parse())
                    .map_err(|_| usage("--listen is a port, or an address such as 127.0.0.1:5901"))
            })?;
            What::Listen(listen, target)
        }
        _ => return Err(usage("needs --to HOST:PORT, --print-token or --sign-out")),
    };
    Ok(Action {
        address: address.to_owned(),
        connect_to,
        what,
    })
}

/// Everything for a person goes to standard error: the other one may be a
/// connection.
struct Terminal;

impl Observer for Terminal {
    fn event(&self, _: &Event) {}

    fn note(&self, text: &str) {
        eprintln!("{text}");
    }
}

fn show(asked: &SignIn) {
    eprintln!(
        "To sign in, open {}\nand check that it shows this code:\n\n  {}\n\nWaiting ...",
        asked.verification_uri_complete, asked.user_code
    );
}

fn connect_error(error: &ForwardError) -> CliError {
    CliError {
        cause: Cause::ConfigError,
        message: error.to_string(),
        retryable: false,
    }
}

/// A token, from a new sign-in if need be.
async fn signed_in(forwarder: &Forwarder) -> Result<String, CliError> {
    match forwarder.token(None).await {
        Err(ForwardError::SignedOut) => {}
        token => return token.map_err(|error| connect_error(&error)),
    }
    let done = forwarder.sign_in(&show).await;
    done.map_err(|error| connect_error(&error))?;
    let token = forwarder.token(None).await;
    token.map_err(|error| connect_error(&error))
}

pub(crate) async fn execute(action: Action) -> Result<(), CliError> {
    let options = ForwardOptions {
        address: action.address.clone(),
        connect_to: action.connect_to.clone(),
        state_dir: home()?,
        extra_ca_file: variable("NODE_EXTRA_CA_CERTS").map(PathBuf::from),
        proxy: text("RELAY_CONNECTOR_PROXY")?,
    };
    let forwarder = Forwarder::new(options, &Terminal)
        .await
        .map_err(config_error)?;
    if action.what == What::SignOut {
        let done = forwarder.sign_out().await;
        done.map_err(|error| connect_error(&error))?;
        eprintln!("Signed out. Connections made with this sign-in end within seconds.");
        return Ok(());
    }
    let token = signed_in(&forwarder).await?;
    match action.what {
        What::PrintToken => println!("{token}"),
        What::SignOut => {}
        What::Stdio(target) => stdio(&forwarder, &target).await?,
        What::Listen(at, target) => {
            let forwarder = Arc::new(forwarder);
            let work = async {
                match target.protocol {
                    Protocol::Tcp => listen(forwarder, at, target).await,
                    Protocol::Udp => associate(forwarder, at, target).await,
                }
            };
            tokio::select! {
                done = work => done?,
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    }
    Ok(())
}

async fn stdio(forwarder: &Forwarder, target: &Target) -> Result<(), CliError> {
    let stream = forwarder.open(target).await;
    let stream = stream.map_err(|error| connect_error(&error))?;
    let (mut from, mut to) = tokio::io::split(stream);
    let up = async {
        let mut input = tokio::io::stdin();
        tokio::io::copy(&mut input, &mut to).await?;
        to.shutdown().await
    };
    let down = async {
        let mut output = tokio::io::stdout();
        let mut buffer = vec![0; 32 * 1024];
        loop {
            let length = from.read(&mut buffer).await?;
            if length == 0 {
                return Ok::<_, std::io::Error>(());
            }
            output.write_all(&buffer[..length]).await?;
            output.flush().await?;
        }
    };
    tokio::pin!(up, down);
    let ended = tokio::select! {
        down = &mut down => down,
        up = &mut up => match up {
            Ok(()) => down.await,
            // The target may have closed, and what it said last still be on its
            // way.
            Err(error) => down.await.map_err(|_| error),
        },
    };
    ended.map_err(|error| config_error(format!("the connection broke: {error}")))
}

fn bound(at: SocketAddr, error: &std::io::Error) -> CliError {
    let hint = if error.kind() == std::io::ErrorKind::AddrInUse {
        "; choose another port with --listen"
    } else {
        ""
    };
    config_error(format!("{at}: {error}{hint}"))
}

async fn listen(forwarder: Arc<Forwarder>, at: SocketAddr, target: Target) -> Result<(), CliError> {
    let listener = TcpListener::bind(at)
        .await
        .map_err(|error| bound(at, &error))?;
    eprintln!("{at} leads to {target}. Ctrl-C stops it.");
    loop {
        let Ok((mut client, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let (forwarder, target) = (forwarder.clone(), target.clone());
        tokio::spawn(async move {
            let _ = client.set_nodelay(true);
            let mut opened = forwarder.open(&target).await;
            if opened
                .as_ref()
                .is_err_and(|it| *it == ForwardError::SignedOut)
            {
                eprintln!("The sign-in has ended.");
                if forwarder.sign_in(&show).await.is_ok() {
                    opened = forwarder.open(&target).await;
                }
            }
            match opened {
                Ok(mut stream) => {
                    let done = tokio::io::copy_bidirectional(&mut client, &mut stream).await;
                    if let Err(error) = done {
                        eprintln!("{target}: the connection broke: {error}");
                    }
                }
                Err(error) => eprintln!("{target}: {error}"),
            }
        });
    }
}

/// Each program that sends to the port has an exchange of its own.
async fn associate(
    forwarder: Arc<Forwarder>,
    at: SocketAddr,
    target: Target,
) -> Result<(), CliError> {
    let socket = tunnel_connector::bind_udp(at)
        .await
        .map_err(|error| bound(at, &error))?;
    let socket = Arc::new(socket);
    eprintln!("{at} (UDP) leads to {target}. Ctrl-C stops it.");
    let mut exchanges: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut buffer = vec![0; 65_536];
    loop {
        let Ok((length, client)) = socket.recv_from(&mut buffer).await else {
            continue;
        };
        exchanges.retain(|_, exchange| !exchange.is_closed());
        let full = exchanges.len() >= MAX_ASSOCIATIONS;
        let exchange = match exchanges.entry(client) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(_) if full => continue,
            std::collections::hash_map::Entry::Vacant(entry) => {
                let (sender, queue) = mpsc::channel(UDP_QUEUE);
                let (forwarder, target) = (forwarder.clone(), target.clone());
                tokio::spawn(exchange_with(
                    forwarder,
                    target,
                    socket.clone(),
                    client,
                    queue,
                ));
                entry.insert(sender)
            }
        };
        enqueue_datagram(exchange, &buffer[..length]);
    }
}

// UDP is best-effort. A full or closed queue drops the datagram before
// copying anything out of the reusable receive buffer.
fn enqueue_datagram(exchange: &mpsc::Sender<Vec<u8>>, payload: &[u8]) {
    if let Ok(slot) = exchange.try_reserve() {
        slot.send(payload.to_vec());
    }
}

async fn exchange_with(
    forwarder: Arc<Forwarder>,
    target: Target,
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    mut queue: mpsc::Receiver<Vec<u8>>,
) {
    let mut datagrams = match forwarder.associate(&target).await {
        Ok(datagrams) => datagrams,
        Err(error) => {
            eprintln!("{target}: {error}");
            return;
        }
    };
    loop {
        tokio::select! {
            () = tokio::time::sleep(UDP_IDLE) => return,
            payload = queue.recv() => {
                let Some(payload) = payload else { return };
                if datagrams.send(&payload).await.is_err() {
                    return;
                }
            }
            answer = datagrams.receive() => match answer {
                Ok(Some(answer)) => {
                    let _ = socket.send_to(&answer, client).await;
                }
                Ok(None) => return,
                Err(error) => {
                    eprintln!("{target}: {error}");
                    return;
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagrams_keep_their_bytes_and_drop_only_while_full() {
        let (sender, mut queue) = mpsc::channel(1);
        let mut buffer = [0x63; 65_507];
        enqueue_datagram(&sender, &buffer);
        buffer.fill(0xa5);
        enqueue_datagram(&sender, &buffer);
        assert_eq!(queue.try_recv().unwrap(), vec![0x63; 65_507]);
        assert!(matches!(
            queue.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        enqueue_datagram(&sender, &[]);
        assert!(queue.try_recv().unwrap().is_empty());
        queue.close();
        enqueue_datagram(&sender, b"after close");
        assert!(matches!(
            queue.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }

    fn read(text: &str) -> Result<Action, CliError> {
        let words: Vec<OsString> = text.split_whitespace().map(OsString::from).collect();
        parse(&words)
    }

    #[test]
    fn a_port_alone_is_the_devices_and_ours() {
        let action = read("https://a--b.example.com --to 5900").unwrap();
        let target = "tcp:localhost:5900".parse().unwrap();
        assert_eq!(
            action.what,
            What::Listen("127.0.0.1:5900".parse().unwrap(), target)
        );
        let action = read("https://a--b.c --udp --to 10.0.0.1:53 --listen 5353").unwrap();
        let target = "udp:10.0.0.1:53".parse().unwrap();
        assert_eq!(
            action.what,
            What::Listen("127.0.0.1:5353".parse().unwrap(), target)
        );
    }

    #[test]
    fn what_does_not_go_together_is_refused() {
        for wrong in [
            "",
            "https://a--b.c",
            "--to 5900",
            "https://a--b.c --to 0",
            "https://a--b.c --to 5900 --stdio --listen 1",
            "https://a--b.c --to 5900 --print-token",
            "https://a--b.c --udp --to 53 --stdio",
            "https://a--b.c --to 5900 --listen here",
            "https://a--b.c --too 5900",
        ] {
            assert!(read(wrong).is_err(), "{wrong}");
        }
    }
}
