// Test-only bindings. Each client owns its socket and all scheduling.
pub use fixture::{Error, Value};
use redis_contract_probe as fixture;
use tokio::io::{AsyncRead, AsyncWrite};

// Scripted probes supply their own byte streams. Live callers promote a
// checked control socket or share the verified factory connection below.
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
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> From<transport::Verified<S, ()>> for Lane {
    fn from(connection: transport::Verified<S, ()>) -> Self {
        Self(connection.share(Default::default()).0)
    }
}

#[cfg(feature = "transport")]
impl Lane {
    pub async fn query_before(
        &self,
        args: &[Vec<u8>],
        deadline: tokio::time::Instant,
    ) -> Result<Value, Error> {
        use transport::Request;
        let name = std::str::from_utf8(&args[0]).unwrap();
        let request = Request::new(name).args(&args[1..]);
        self.0
            .run(request, deadline)
            .await
            .map(|reply| owned(reply.value()))
            .map_err(failure)
    }
}

// The common fixture has String slots. The empty string represents None
// unambiguously since a Transport code is always nonempty. Never infer ERR
// or put arbitrary server detail into a diagnostic.
#[cfg(feature = "transport")]
fn observed_code(code: Option<&str>) -> String {
    code.unwrap_or_default().to_owned()
}

#[cfg(feature = "transport")]
pub(crate) fn failure(error: transport::Error) -> Error {
    match error.sent() {
        transport::Sent::No => Error::NotDispatched,
        transport::Sent::Unknown => Error::OutcomeUnknown,
        transport::Sent::Answered => {
            let server = error.server().expect("answered without a server error");
            Error::Server(observed_code(server.code()))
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
        V::Error(line) => Value::Rejected(observed_code(line.code())),
    }
}
