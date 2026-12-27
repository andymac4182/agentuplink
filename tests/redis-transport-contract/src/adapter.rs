// Test-only bindings. Each client owns its socket and all scheduling.
pub use fixture::{Error, Value};
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(not(feature = "transport"))]
pub fn open(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> fixture::Lane {
    fixture::Session::new(io)
        .into_lane()
        .expect("empty connection")
}

#[cfg(feature = "transport")]
pub fn open(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Lane {
    Lane(transport::share_verified(io, Default::default()))
}

#[cfg(feature = "transport")]
#[derive(Clone)]
pub struct Lane(pub(crate) transport::Shared);
#[cfg(feature = "transport")]
impl Lane {
    pub async fn query_before(
        &self,
        args: &[Vec<u8>],
        deadline: tokio::time::Instant,
    ) -> Result<Value, Error> {
        use transport::{Request, Sent};
        let name = std::str::from_utf8(&args[0]).unwrap();
        let request = Request::new(name).args(&args[1..]);
        match self.0.run(request, deadline).await {
            Ok(reply) => Ok(owned(reply.value())),
            Err(failure) => Err(match failure.sent() {
                Sent::No => Error::NotDispatched,
                Sent::Unknown => Error::OutcomeUnknown,
                Sent::Answered => Error::Server(
                    failure
                        .server()
                        .and_then(|e| e.code())
                        .unwrap_or("ERR")
                        .into(),
                ),
            }),
        }
    }
}

#[cfg(feature = "transport")]
pub(crate) fn owned(value: transport::Value<'_>) -> Value {
    use transport::Value as V;
    match value {
        V::Status(data) => Value::Simple(data.to_vec()),
        V::Integer(v) => Value::Integer(v),
        V::Bulk(data) => Value::Bulk(Some(data.to_vec())),
        V::Null => Value::Bulk(None),
        V::NullArray => Value::NullArray,
        V::Array(a) => Value::Array(a.map(owned).collect()),
        V::Error(line) => Value::Rejected(line.code().unwrap_or("ERR").into()),
    }
}
