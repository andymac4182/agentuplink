//! A longer way between two processes on this computer: every byte or
//! datagram arrives `delay` later.  Threads, because a timer of the runtime
//! has whole milliseconds.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    io::{Read, Write},
    net::{SocketAddr, UdpSocket},
    sync::mpsc::Sender,
    time::{Duration, Instant},
};

use super::run::Outcome;

type Later = Sender<(Instant, Vec<u8>)>;

fn wait_until(at: Instant) {
    let left = at.saturating_duration_since(Instant::now());
    if !left.is_zero() {
        std::thread::sleep(left);
    }
}

/// Pass datagrams on to `to`, and the answers back.
pub fn datagrams(at: SocketAddr, to: SocketAddr, delay: Duration) -> Outcome {
    let front = UdpSocket::bind(at).map_err(|error| error.to_string())?;
    std::thread::spawn(move || {
        let mut flows: BTreeMap<SocketAddr, Later> = BTreeMap::new();
        let mut buffer = vec![0; 65_536];
        loop {
            let Ok((length, client)) = front.recv_from(&mut buffer) else {
                continue;
            };
            let flow = match flows.entry(client) {
                Entry::Occupied(flow) => flow.into_mut(),
                Entry::Vacant(empty) => {
                    let sockets = UdpSocket::bind("127.0.0.1:0")
                        .and_then(|back| Ok((back.try_clone()?, back, front.try_clone()?)));
                    let Ok((send_back, back, front)) = sockets else {
                        continue;
                    };
                    let answers = later(front, client, delay);
                    std::thread::spawn(move || {
                        let mut buffer = vec![0; 65_536];
                        loop {
                            if let Ok(length) = back.recv(&mut buffer) {
                                let _ = answers.send((Instant::now(), buffer[..length].to_vec()));
                            }
                        }
                    });
                    empty.insert(later(send_back, to, delay))
                }
            };
            let _ = flow.send((Instant::now(), buffer[..length].to_vec()));
        }
    });
    Ok(())
}

fn later(socket: UdpSocket, to: SocketAddr, delay: Duration) -> Later {
    let (sender, receiver) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
    std::thread::spawn(move || {
        while let Ok((at, datagram)) = receiver.recv() {
            wait_until(at + delay);
            let _ = socket.send_to(&datagram, to);
        }
    });
    sender
}

/// Pass TCP connections on to `to`, every byte `delay` later each way.
pub fn connections(at: SocketAddr, to: SocketAddr, delay: Duration) -> Outcome {
    let listener = std::net::TcpListener::bind(at).map_err(|error| error.to_string())?;
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let pair = client.and_then(|client| {
                let server = std::net::TcpStream::connect(to)?;
                client.set_nodelay(true)?;
                server.set_nodelay(true)?;
                Ok([(client.try_clone()?, server.try_clone()?), (server, client)])
            });
            for (mut from, mut to) in pair.into_iter().flatten() {
                let (sender, receiver) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
                std::thread::spawn(move || {
                    let mut buffer = vec![0; 65_536];
                    while let Ok(length @ 1..) = from.read(&mut buffer) {
                        let _ = sender.send((Instant::now(), buffer[..length].to_vec()));
                    }
                });
                std::thread::spawn(move || {
                    while let Ok((at, bytes)) = receiver.recv() {
                        wait_until(at + delay);
                        if to.write_all(&bytes).is_err() {
                            return;
                        }
                    }
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    Ok(())
}
