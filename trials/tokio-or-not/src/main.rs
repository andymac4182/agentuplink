//! relay LANE THREADS CERTIFICATES: one small relay, made with one of several runtimes.
//! It says its two ports, callers first, on its first line.
mod own;
mod shared;
mod wire;
mod with_compio;
mod with_monoio;
mod with_smol;
mod with_tokio;

use std::{
    net::{TcpListener, TcpStream},
    thread,
};

#[derive(Clone, Copy)]
pub enum Door {
    Caller,
    Exit,
}

/// Gives a socket to the lane: its number at its door says which core.
pub type Start = Box<dyn Fn(usize, Door, TcpStream) + Send + Sync>;

/// Each core's own thread to one of the processors that the process may use.
pub fn pin_to(index: usize) {
    // SAFETY: a zeroed set is an empty one, and it outlives the calls.
    unsafe {
        let mut all: libc::cpu_set_t = std::mem::zeroed();
        libc::sched_getaffinity(0, size_of_val(&all), &raw mut all);
        let mine: Vec<_> = (0..libc::CPU_SETSIZE as usize)
            .filter(|it| libc::CPU_ISSET(*it, &all))
            .collect();
        let mut one: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(mine[index % mine.len()], &mut one);
        libc::sched_setaffinity(0, size_of_val(&one), &raw const one);
    }
}

fn main() {
    let mut words = std::env::args().skip(1);
    let lane = words.next().expect("a lane");
    let threads: usize = words
        .next()
        .and_then(|it| it.parse().ok())
        .expect("how many threads");
    let tls = wire::server_config(&words.next().expect("the certificates' folder"));
    let callers = TcpListener::bind("127.0.0.1:0").expect("a port");
    let exits = TcpListener::bind("127.0.0.1:0").expect("a port");
    let start = match lane.as_str() {
        "tokio-today" => with_tokio::shared_workers(threads, true, tls),
        "tokio-shared" => with_tokio::shared_workers(threads, false, tls),
        "tokio-cores" => with_tokio::one_for_each_core(threads, false, tls),
        "tokio-cores-today" => with_tokio::one_for_each_core(threads, true, tls),
        "compio-uring" => with_compio::one_for_each_core(threads, true, false, tls),
        "compio-uring-today" => with_compio::one_for_each_core(threads, true, true, tls),
        "compio-epoll" => with_compio::one_for_each_core(threads, false, false, tls),
        "monoio-uring" => with_monoio::one_for_each_core(threads, tls),
        "smol-cores" => with_smol::one_for_each_core(threads, tls),
        "own-epoll" => own::one_for_each_core(threads, tls),
        _ => panic!("no such lane"),
    };
    println!(
        "{} {}",
        callers.local_addr().expect("a port").port(),
        exits.local_addr().expect("a port").port()
    );
    thread::scope(|scope| {
        for (door, listener) in [(Door::Caller, callers), (Door::Exit, exits)] {
            let start = &start;
            scope.spawn(move || {
                for (index, socket) in listener.incoming().enumerate() {
                    let Ok(socket) = socket else { continue };
                    socket.set_nodelay(true).expect("a socket");
                    socket.set_nonblocking(true).expect("a socket");
                    start(index, door, socket);
                }
            });
        }
    });
}
