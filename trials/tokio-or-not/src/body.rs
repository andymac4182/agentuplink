// Included by each lane with tasks, after it has said what `Rd`, `Wr`, `split`,
// `sleep` and `spawn` are. One task for each connection: it owns the TLS state,
// one read that is always waiting, and at most one write.
use std::{collections::HashMap, future::{Future, poll_fn}, io, pin::{Pin, pin}, sync::Arc, task::Poll};

use bytes::BytesMut;
use tokio::sync::mpsc::unbounded_channel;

use crate::{shared::{Event, Order, Shared, What}, wire::{self, Asked, Tls}};

async fn read_next(mut rd: Rd) -> (Rd, io::Result<Chunk>) {
    let came = rd.read().await;
    (rd, came)
}

async fn write_next(mut wr: Wr, out: Vec<u8>) -> (Wr, Vec<u8>, io::Result<()>) {
    let (out, done) = wr.write(out).await;
    (wr, out, done)
}

/// Waits for ever when there is nothing to wait for.
async fn maybe<F: Future>(mut it: Pin<&mut Option<F>>) -> F::Output {
    poll_fn(|context| match it.as_mut().as_pin_mut() {
        Some(it) => it.poll(context),
        None => Poll::Pending,
    })
    .await
}

struct Call {
    id: u32,
    exit: usize,
    /// Unknown until the head is there.
    left: Option<u64>,
    /// Given to the socket's buffer, not yet handed back as credit.
    owed: u64,
}

pub async fn caller(rd: Rd, wr: Wr, shared: Arc<Shared>) -> io::Result<()> {
    let mut tls = Tls::server(&shared.tls);
    let (mut plain, mut out, mut spare) = (BytesMut::new(), Vec::new(), Vec::new());
    let (back, mut events) = unbounded_channel();
    let mut wr = Some(wr);
    let mut reading = pin!(read_next(rd));
    let mut writing = pin!(None);
    let mut timer = pin!(sleep(wire::PATIENCE));
    let mut call: Option<Call> = None;
    let done = loop {
        tls.drain(&mut out);
        if !out.is_empty() && let Some(wr) = wr.take() {
            writing.set(Some(write_next(wr, std::mem::replace(&mut out, std::mem::take(&mut spare)))));
        }
        tokio::select! {
            biased;
            (it, buffer, done) = maybe(writing.as_mut()) => {
                writing.set(None);
                wr = Some(it);
                spare = buffer;
                if let Err(error) = done { break Err(error) }
                if let Some(call) = &mut call && call.owed >= wire::WINDOW / 4 {
                    let bytes = std::mem::take(&mut call.owed);
                    shared.order(call.exit, Order::Credit { call: call.id, bytes });
                }
            }
            Some(event) = events.recv() => {
                let mut event = Some(event);
                let mut lost = false;
                while let Some(Event { call: id, what }) = event.take() {
                    if let Some(now) = &mut call && now.id == id {
                        match what {
                            What::Head(length) => {
                                now.left = Some(length);
                                tls.say(&wire::answer_head(length));
                            }
                            What::Data(body) => {
                                tls.say(&body);
                                now.owed += body.len() as u64;
                                now.left = now.left.map(|it| it - body.len() as u64);
                            }
                            What::Lost => lost = true,
                        }
                        if now.left == Some(0) {
                            call = None;
                            timer.set(sleep(wire::PATIENCE));
                        }
                    }
                    event = events.try_recv().ok();
                }
                if lost { break Err(io::Error::other("the exit went away")) }
            }
            (rd, came) = reading.as_mut() => {
                let ended = match came {
                    Ok(came) if came.is_empty() => true,
                    Ok(came) => tls.feed(&came, &mut plain).is_err(),
                    Err(_) => true,
                };
                if ended { break Ok(()) }
                reading.set(read_next(rd));
            }
            () = timer.as_mut() => break Err(io::ErrorKind::TimedOut.into()),
        }
        if call.is_none() && !plain.is_empty() {
            match wire::request(&mut plain)? {
                Some(Asked::Call(asked)) => {
                    let id = shared.call();
                    if shared.owner.is_some() {
                        exchange(id, asked.exit, asked.kind, asked.body, back.clone(), shared.clone());
                    } else if !shared.order(asked.exit, Order::Open { call: id, kind: asked.kind, body: asked.body, back: back.clone() }) {
                        break Err(io::Error::other("no such exit"));
                    }
                    call = Some(Call { id, exit: asked.exit, left: None, owed: 0 });
                    timer.set(sleep(wire::PATIENCE));
                    if plain.is_empty() { plain = BytesMut::new() }
                }
                Some(Asked::Join(_)) => break Err(io::Error::other("the wrong door")),
                None => {}
            }
        }
    };
    if let Some(call) = call {
        shared.order(call.exit, Order::Cancel { call: call.id });
    }
    done
}

pub async fn exit(rd: Rd, wr: Wr, shared: Arc<Shared>) -> io::Result<()> {
    let mut tls = Tls::server(&shared.tls);
    let (mut plain, mut out, mut spare) = (BytesMut::new(), Vec::new(), Vec::new());
    let mut frames = Vec::new();
    let (tell, mut orders) = unbounded_channel();
    let mut calls = HashMap::new();
    let mut joined = false;
    let mut wr = Some(wr);
    let mut reading = pin!(read_next(rd));
    let mut writing = pin!(None);
    loop {
        if !frames.is_empty() {
            tls.say(&frames);
            frames.clear();
        }
        tls.drain(&mut out);
        if !out.is_empty() && let Some(wr) = wr.take() {
            writing.set(Some(write_next(wr, std::mem::replace(&mut out, std::mem::take(&mut spare)))));
        }
        tokio::select! {
            biased;
            (it, buffer, done) = maybe(writing.as_mut()) => {
                writing.set(None);
                wr = Some(it);
                spare = buffer;
                if done.is_err() { break }
            }
            Some(order) = orders.recv() => {
                let mut order = Some(order);
                while let Some(now) = order.take() {
                    match now {
                        Order::Open { call, kind, body, back } => {
                            calls.insert(call, back);
                            wire::frame(&mut frames, None, wire::OPEN, call, &[&[kind], &body]);
                        }
                        Order::Credit { call, bytes } => wire::frame(&mut frames, None, wire::CREDIT, call, &[&bytes.to_be_bytes()]),
                        Order::Cancel { call } => {
                            calls.remove(&call);
                            wire::frame(&mut frames, None, wire::CANCEL, call, &[]);
                        }
                    }
                    order = orders.try_recv().ok();
                }
            }
            (rd, came) = reading.as_mut() => {
                match came {
                    Ok(came) if came.is_empty() => break,
                    Ok(came) => if tls.feed(&came, &mut plain).is_err() { break },
                    Err(_) => break,
                }
                reading.set(read_next(rd));
                if !joined {
                    let Some(Asked::Join(which)) = wire::request(&mut plain)? else { continue };
                    joined = true;
                    tls.say(wire::JOINED);
                    let _ = shared.exits[which].set(tell.clone());
                }
                while let Some(frame) = wire::next_frame(&mut plain) {
                    let call = frame.call;
                    let (what, last) = match frame.kind {
                        wire::HEAD => (What::Head(u64::from_be_bytes(frame.body[..8].try_into().expect("eight"))), false),
                        // The first byte says whether it is the last piece.
                        _ => (What::Data(bytes::Bytes::slice(&frame.body, 1..)), frame.body[0] == 1),
                    };
                    if let Some(owner) = &shared.owner {
                        let _ = owner.send(crate::shared::ToOwner::Event(Event { call, what }));
                        if last { calls.remove(&call); }
                    } else if let Some(back) = calls.get(&call) {
                        let _ = back.send(Event { call, what });
                        if last { calls.remove(&call); }
                    }
                }
            }
        }
    }
    for (call, back) in calls {
        let _ = back.send(Event { call, what: What::Lost });
    }
    Ok(())
}
