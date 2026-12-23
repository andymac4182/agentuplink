//! Message-oriented adapter for one CONNECT-UDP stream. The receive future
//! lives in the stream between polls, so cancellation of a single next()
//! cannot lose the first half of a capsule.

use crate::{Error, Message, Role, WindowProfile, client::ClientGuard, codec, target::Association};
use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream, sink, stream};
use progress::{Half, Progress};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

mod progress;
#[cfg(test)]
mod tests;

pub(crate) type ClientStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
pub(crate) type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

enum Writer {
    Client(h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
    Server(h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
    H2(h2::SendStream<Bytes>),
}

enum Reader {
    Client(h3::client::RequestStream<h3_quinn::RecvStream, Bytes>),
    Server(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>),
    H2(h2::RecvStream),
}

impl Writer {
    async fn write(&mut self, body: Bytes, close: bool) -> Result<(), Error> {
        match self {
            Self::Client(send) => {
                send.send_data(body).await.map_err(|_| Error::Closed)?;
                if close {
                    send.finish().await.map_err(|_| Error::Closed)?;
                }
            }
            Self::Server(send) => {
                send.send_data(body).await.map_err(|_| Error::Closed)?;
                if close {
                    send.finish().await.map_err(|_| Error::Closed)?;
                }
            }
            Self::H2(send) => {
                // h2::SendStream::send_data alone can queue without limit.
                // Reserve flow-control credit before handing over each slice.
                let mut remaining = body;
                while !remaining.is_empty() {
                    send.reserve_capacity(remaining.len());
                    if send.capacity() == 0 {
                        std::future::poll_fn(|cx| send.poll_capacity(cx))
                            .await
                            .ok_or(Error::Closed)?
                            .map_err(|_| Error::Closed)?;
                    }
                    let amount = remaining.len().min(send.capacity());
                    if amount == 0 {
                        continue;
                    }
                    let chunk = remaining.split_to(amount);
                    send.send_data(chunk, close && remaining.is_empty())
                        .map_err(|_| Error::Closed)?;
                }
            }
        }
        Ok(())
    }
}

fn copy(mut data: impl Buf) -> Bytes {
    data.copy_to_bytes(data.remaining())
}

impl Reader {
    async fn receive(&mut self) -> Result<Option<Bytes>, Error> {
        match self {
            Self::Client(stream) => stream
                .recv_data()
                .await
                .map(|chunk| chunk.map(copy))
                .map_err(|_| Error::Closed),
            Self::Server(stream) => stream
                .recv_data()
                .await
                .map(|chunk| chunk.map(copy))
                .map_err(|_| Error::Closed),
            Self::H2(stream) => {
                let data = stream.data().await.transpose().map_err(|_| Error::Closed)?;
                if let Some(chunk) = &data {
                    stream
                        .flow_control()
                        .release_capacity(chunk.len())
                        .map_err(|_| Error::Closed)?;
                }
                Ok(data)
            }
        }
    }
}

struct Input {
    reader: Reader,
    target: Option<Arc<Association>>,
    capsules: codec::Capsules,
    decoder: codec::Decoder,
    pending: Bytes,
    ended: bool,
}

impl Input {
    async fn read(mut self) -> Result<Option<(Message, Self)>, Error> {
        if self.ended {
            return Ok(None);
        }
        // Reuse one scratch buffer for this message's actual service
        // deliveries. An idle association retains no completed buffer.
        let mut received = Vec::new();
        loop {
            if self.pending.is_empty() {
                let Some(chunk) = self.reader.receive().await? else {
                    self.capsules.finish()?;
                    self.decoder.finish()?;
                    return Ok(None);
                };
                self.pending = chunk;
            }
            let message = match &self.target {
                None => self.decoder.push(&mut self.pending)?,
                Some(target) => {
                    let Some(payload) = self.capsules.push(&mut self.pending)? else {
                        continue;
                    };
                    target.to_service(&payload, &mut received).await?;
                    self.decoder.datagram(&received)?
                }
            };
            if let Some(message) = message {
                self.ended = matches!(message, Message::Close(_));
                return Ok(Some((message, self)));
            }
        }
    }
}

// Keep at most one outstanding pong across cancelled reads. The caller
// still sees the original Ping so its physical silence timer is armed.
enum Heartbeat {
    Manual,
    Listening,
    Queued(Bytes),
    Flushing(Bytes),
    Delivered(Bytes),
}

impl Heartbeat {
    /// Either half may complete a Pong. Keep the Ping for the stream and
    /// finish the reply before accepting another application message.
    fn poll_reply(
        &mut self,
        mut writer: Pin<&mut (dyn Sink<Message, Error = Error> + Send)>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        if let Self::Queued(bytes) = self {
            std::task::ready!(writer.as_mut().poll_ready(cx))?;
            writer.as_mut().start_send(Message::Pong(bytes.clone()))?;
            *self = Self::Flushing(std::mem::take(bytes));
        }
        if let Self::Flushing(bytes) = self {
            std::task::ready!(writer.poll_flush(cx))?;
            *self = Self::Delivered(std::mem::take(bytes));
        }
        Poll::Ready(Ok(()))
    }
}

/// One authenticated control or data association. There is no independent
/// application queue. A flush waits for the bounded HTTP write.
pub struct Socket {
    local_addr: SocketAddr,
    window_profile: WindowProfile,
    writer: Pin<Box<dyn Sink<Message, Error = Error> + Send>>,
    reader: Pin<Box<dyn Stream<Item = Result<Message, Error>> + Send>>,
    _client: Option<Box<dyn Send>>,
    close_sent: bool,
    heartbeat: Heartbeat,
    progress: Progress,
}

impl Socket {
    /// Have the stream answer pings before delivering them to a liveness
    /// observer. Enable this once the handshake passes control to the actors.
    pub fn enable_auto_pong(&mut self) {
        if matches!(self.heartbeat, Heartbeat::Manual) {
            self.heartbeat = Heartbeat::Listening;
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The flow-control profile successfully negotiated for this association.
    ///
    /// A socket starts at [`WindowProfile::Standard`] and changes to
    /// [`WindowProfile::Large`] only after the authenticated CONNECT exchange
    /// has carried the exact large-flow acknowledgement.
    pub fn window_profile(&self) -> WindowProfile {
        self.window_profile
    }

    pub(crate) fn set_window_profile(&mut self, profile: WindowProfile) {
        self.window_profile = profile;
    }

    pub(crate) fn client(
        stream: ClientStream,
        role: Role,
        limit: usize,
        addr: SocketAddr,
        guard: ClientGuard,
    ) -> Self {
        let (tx, rx) = stream.split();
        Self::new(
            Writer::Client(tx),
            Reader::Client(rx),
            role,
            limit,
            addr,
            None,
            Some(Box::new(guard)),
        )
    }

    pub(crate) fn server(
        stream: ServerStream,
        role: Role,
        limit: usize,
        addr: SocketAddr,
        target: Association,
    ) -> Self {
        let (tx, rx) = stream.split();
        Self::new(
            Writer::Server(tx),
            Reader::Server(rx),
            role,
            limit,
            addr,
            Some(target),
            None,
        )
    }

    pub(crate) fn h2_server(
        stream: crate::tcp::H2Stream,
        role: Role,
        limit: usize,
        addr: SocketAddr,
        target: Association,
    ) -> Self {
        Self::new(
            Writer::H2(stream.tx),
            Reader::H2(stream.rx),
            role,
            limit,
            addr,
            Some(target),
            None,
        )
    }

    pub(crate) fn h2_client(
        stream: crate::tcp::H2Stream,
        role: Role,
        limit: usize,
        addr: SocketAddr,
        guard: Box<dyn Send>,
    ) -> Self {
        Self::new(
            Writer::H2(stream.tx),
            Reader::H2(stream.rx),
            role,
            limit,
            addr,
            None,
            Some(guard),
        )
    }

    fn new(
        writer: Writer,
        reader: Reader,
        role: Role,
        limit: usize,
        local_addr: SocketAddr,
        target: Option<Association>,
        guard: Option<Box<dyn Send>>,
    ) -> Self {
        let target = target.map(Arc::new);
        let outbound = target.clone();
        let writer = sink::unfold(Some(writer), move |writer, message| {
            let outbound = outbound.clone();
            async move {
                let mut writer = writer.ok_or(Error::Closed)?;
                let close = matches!(message, Message::Close(_));
                if let Some(target) = outbound {
                    // Keep the service hop datagram-by-datagram. Only the
                    // reliable CONNECT write is shared, and only within
                    // one bounded logical message. Nothing is buffered
                    // across flushes or across a Close.
                    let fragments = codec::Fragments::new(role, limit, message)?;
                    let mut capsules = fragments.capsule_buffer()?;
                    let mut request = Vec::new();
                    let mut response = Vec::new();
                    for (flag, data) in fragments.iter() {
                        request.clear();
                        request
                            .try_reserve_exact(data.len() + 1)
                            .map_err(|_| Error::Limit)?;
                        request.push(flag);
                        request.extend_from_slice(data);
                        target.deliver_response(&request, &mut response).await?;
                        codec::append_capsule(&mut capsules, &response)?;
                    }
                    writer.write(Bytes::from(capsules), close).await?;
                } else {
                    writer
                        .write(codec::encode(role, limit, message)?, close)
                        .await?;
                }
                Ok::<_, Error>((!close).then_some(writer))
            }
        });
        let reader = stream::try_unfold(
            Input {
                reader,
                target,
                capsules: Default::default(),
                decoder: codec::Decoder::new(role, limit),
                pending: Bytes::new(),
                ended: false,
            },
            Input::read,
        );
        Self {
            local_addr,
            window_profile: WindowProfile::Standard,
            writer: Box::pin(writer),
            reader: Box::pin(reader),
            _client: guard,
            close_sent: false,
            heartbeat: Heartbeat::Manual,
            progress: Progress::default(),
        }
    }
}

impl Stream for Socket {
    type Item = Result<Message, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        use std::task::ready;
        let this = self.as_mut().get_mut();
        loop {
            match &this.heartbeat {
                Heartbeat::Manual => return this.reader.as_mut().poll_next(cx),
                Heartbeat::Listening => match ready!(this.reader.as_mut().poll_next(cx)) {
                    Some(Ok(Message::Ping(bytes))) if !this.close_sent => {
                        this.heartbeat = Heartbeat::Queued(bytes)
                    }
                    other => return Poll::Ready(other),
                },
                Heartbeat::Queued(_) | Heartbeat::Flushing(_) => {
                    ready!(this.progress.poll(Half::Stream, cx, |cx| {
                        this.heartbeat.poll_reply(this.writer.as_mut(), cx)
                    }))?;
                }
                Heartbeat::Delivered(bytes) => {
                    let ping = Message::Ping(bytes.clone());
                    this.heartbeat = Heartbeat::Listening;
                    return Poll::Ready(Some(Ok(ping)));
                }
            }
        }
    }
}

impl Sink<Message> for Socket {
    type Error = Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if self.close_sent {
            return Poll::Ready(Err(Error::Closed));
        }
        let this = self.get_mut();
        this.progress.poll(Half::Sink, cx, |cx| {
            std::task::ready!(this.heartbeat.poll_reply(this.writer.as_mut(), cx))?;
            this.writer.as_mut().poll_ready(cx)
        })
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
        if self.close_sent || !matches!(self.progress, Progress::Idle) {
            return Err(Error::Closed);
        }
        self.close_sent = matches!(item, Message::Close(_));
        self.writer.as_mut().start_send(item)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let this = self.get_mut();
        this.progress.poll(Half::Sink, cx, |cx| {
            std::task::ready!(this.heartbeat.poll_reply(this.writer.as_mut(), cx))?;
            this.writer.as_mut().poll_flush(cx)
        })
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        // A plain SinkExt::close must also finish the HTTP request.
        if !self.close_sent {
            std::task::ready!(self.as_mut().poll_ready(cx))?;
            self.as_mut().start_send(Message::Close(None))?;
        }
        let this = self.get_mut();
        this.progress
            .poll(Half::Sink, cx, |cx| this.writer.as_mut().poll_close(cx))
    }
}
