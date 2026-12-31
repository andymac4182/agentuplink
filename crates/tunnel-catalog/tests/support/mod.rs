//! Small live Redis fixture adapter for external integration tests.
//!
//! The fixture speaks Redis through the workspace's bounded `redis-transport`
//! implementation. It keeps the older test call shapes local to this
//! directory so tests can focus on catalog behavior rather than RESP details.

// Each integration-test binary uses a different subset of the fixture API.
#[allow(dead_code)]
pub mod redis {
    use std::{sync::Arc, time::Duration};

    use redis_transport::{
        ConnectConfig, Decode, Endpoint, Factory, Fresh, LeaseConfig, Leases, Reply, Request,
        Shared, SharedConfig, Stream, Value, Verify,
    };
    use tokio::time::Instant;

    const REQUEST_BUDGET: Duration = Duration::from_secs(60);

    /// A Redis URL address supported by the integration-test proxies.
    #[derive(Clone, Debug)]
    pub enum ConnectionAddr {
        Tcp(String, u16),
        TcpTls { host: String, port: u16 },
        Unix(String),
    }

    #[derive(Clone)]
    pub struct RedisSettings {
        username: Option<String>,
        password: Option<String>,
        database: i64,
    }

    impl RedisSettings {
        pub fn username(&self) -> Option<&str> {
            self.username.as_deref()
        }

        pub fn password(&self) -> Option<&str> {
            self.password.as_deref()
        }

        pub fn db(&self) -> i64 {
            self.database
        }
    }

    #[derive(Clone)]
    pub struct ConnectionInfo {
        address: ConnectionAddr,
        settings: RedisSettings,
    }

    impl ConnectionInfo {
        pub fn addr(&self) -> &ConnectionAddr {
            &self.address
        }

        pub fn redis_settings(&self) -> &RedisSettings {
            &self.settings
        }
    }

    pub trait IntoConnectionInfo {
        fn into_connection_info(self) -> Result<ConnectionInfo, redis_transport::Error>;
    }

    impl IntoConnectionInfo for &str {
        fn into_connection_info(self) -> Result<ConnectionInfo, redis_transport::Error> {
            parse_connection_info(self)
        }
    }

    impl IntoConnectionInfo for String {
        fn into_connection_info(self) -> Result<ConnectionInfo, redis_transport::Error> {
            parse_connection_info(&self)
        }
    }

    fn refused(why: &'static str) -> redis_transport::Error {
        redis_transport::Error::refused(why)
    }

    fn parse_connection_info(url: &str) -> Result<ConnectionInfo, redis_transport::Error> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| refused("not a Redis URL"))?;
        let tls = match scheme {
            "redis" | "valkey" => false,
            "rediss" | "valkeys" => true,
            _ => return Err(refused("not a Redis URL")),
        };
        if rest.contains(['?', '#']) || rest.contains(char::is_control) {
            return Err(refused("the Redis URL has an unsupported option"));
        }
        let (server, database) = match rest.split_once('/') {
            Some((server, path)) if path.is_empty() || path.bytes().all(|b| b.is_ascii_digit()) => {
                let database = if path.is_empty() {
                    0
                } else {
                    path.parse()
                        .map_err(|_| refused("invalid Redis database"))?
                };
                (server, database)
            }
            Some(_) => return Err(refused("invalid Redis database")),
            None => (rest, 0),
        };
        let (login, address) = match server.rsplit_once('@') {
            Some((login, address)) => (Some(login), address),
            None => (None, server),
        };
        let (host, port) = match address.strip_prefix('[') {
            Some(rest) => {
                let (host, suffix) = rest
                    .split_once(']')
                    .ok_or_else(|| refused("invalid Redis host"))?;
                let port = match suffix {
                    "" => 6379,
                    suffix => suffix
                        .strip_prefix(':')
                        .ok_or_else(|| refused("invalid Redis port"))?
                        .parse()
                        .map_err(|_| refused("invalid Redis port"))?,
                };
                (host, port)
            }
            None => match address.split_once(':') {
                Some((host, port)) => (
                    host,
                    port.parse().map_err(|_| refused("invalid Redis port"))?,
                ),
                None => (address, 6379),
            },
        };
        if host.is_empty() || port == 0 {
            return Err(refused("invalid Redis address"));
        }
        let (username, password) = match login {
            Some(login) => {
                let (username, password) = login.split_once(':').unwrap_or(("", login));
                (
                    (!username.is_empty()).then(|| username.to_owned()),
                    (!password.is_empty()).then(|| password.to_owned()),
                )
            }
            None => (None, None),
        };
        Ok(ConnectionInfo {
            address: if tls {
                ConnectionAddr::TcpTls {
                    host: host.to_owned(),
                    port,
                }
            } else {
                ConnectionAddr::Tcp(host.to_owned(), port)
            },
            settings: RedisSettings {
                username,
                password,
                database,
            },
        })
    }

    struct CheckServer;

    impl Verify for CheckServer {
        type Identity = ();

        async fn verify(
            &self,
            fresh: &mut Fresh<'_>,
        ) -> Result<Self::Identity, redis_transport::Error> {
            let reply = fresh.run(Request::new("PING")).await?;
            match reply.value() {
                Value::Status(b"PONG") | Value::Bulk(b"PONG") => Ok(()),
                Value::Error(_) => Err(redis_transport::Error::refused(
                    "Redis rejected its PING check",
                )),
                _ => Err(redis_transport::Error::refused(
                    "Redis connection check returned an unexpected answer",
                )),
            }
        }
    }

    #[derive(Clone)]
    pub struct Client {
        factory: Arc<Factory<CheckServer, Endpoint>>,
    }

    impl Client {
        pub fn open(url: impl AsRef<str>) -> Result<Self, redis_transport::Error> {
            let url = url.as_ref();
            let tls = url.starts_with("rediss://") || url.starts_with("valkeys://");
            let tls = tls.then(default_tls_config);
            let (endpoint, login) = Endpoint::from_url(url, tls)?;
            Ok(Self {
                factory: Arc::new(Factory::new(
                    endpoint,
                    login,
                    CheckServer,
                    ConnectConfig::default(),
                )),
            })
        }

        pub async fn get_multiplexed_async_connection(
            &self,
        ) -> Result<aio::MultiplexedConnection, redis_transport::Error> {
            let verified = self
                .factory
                .connect(Instant::now() + REQUEST_BUDGET)
                .await?;
            let (shared, ()) = verified.share(SharedConfig {
                silence: REQUEST_BUDGET,
                ..SharedConfig::default()
            });
            let leases = Leases::new(
                Arc::clone(&self.factory),
                LeaseConfig {
                    connections: 4,
                    ..LeaseConfig::default()
                },
            );
            Ok(MultiplexedConnection { shared, leases })
        }
    }

    fn default_tls_config() -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("the AWS-LC TLS provider has supported protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    pub mod aio {
        pub type MultiplexedConnection = super::MultiplexedConnection;
    }

    #[derive(Clone)]
    pub struct MultiplexedConnection {
        shared: Shared,
        leases: Leases<Stream, ()>,
    }

    impl MultiplexedConnection {
        pub async fn run_leased<T: FromRedisValue>(
            &self,
            request: Request,
        ) -> Result<T, redis_transport::Error> {
            let reply = self.run_leased_reply(request).await?;
            decode_first(reply)
        }

        async fn run_leased_reply(
            &self,
            request: Request,
        ) -> Result<Reply, redis_transport::Error> {
            let deadline = Instant::now() + REQUEST_BUDGET;
            let mut lease = self.leases.lease(deadline).await?;
            lease.run(request, deadline).await
        }
    }

    pub trait FromRedisValue: for<'a> Decode<'a> {}

    impl<T> FromRedisValue for T where T: for<'a> Decode<'a> {}

    fn decode_first<T: FromRedisValue>(reply: Reply) -> Result<T, redis_transport::Error> {
        T::decode(reply.value())
    }

    async fn run_shared<T: FromRedisValue>(
        connection: &MultiplexedConnection,
        request: Request,
    ) -> Result<T, redis_transport::Error> {
        let reply = connection
            .shared
            .run(request, Instant::now() + REQUEST_BUDGET)
            .await?;
        decode_first(reply)
    }

    pub trait RedisArg {
        fn append_to(&self, args: &mut Vec<Vec<u8>>);
    }

    impl<T: RedisArg + ?Sized> RedisArg for &T {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            (**self).append_to(args);
        }
    }

    impl RedisArg for str {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.push(self.as_bytes().to_vec());
        }
    }

    impl RedisArg for String {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.push(self.as_bytes().to_vec());
        }
    }

    impl RedisArg for [u8] {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.push(self.to_vec());
        }
    }

    impl<const N: usize> RedisArg for [u8; N] {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.push(self.to_vec());
        }
    }

    impl RedisArg for Vec<u8> {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.push(self.clone());
        }
    }

    impl RedisArg for [&str] {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.extend(self.iter().map(|arg| arg.as_bytes().to_vec()));
        }
    }

    impl RedisArg for [String] {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.extend(self.iter().map(|arg| arg.as_bytes().to_vec()));
        }
    }

    impl RedisArg for Vec<String> {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.extend(self.iter().map(|arg| arg.as_bytes().to_vec()));
        }
    }

    macro_rules! number_args {
        ($($number:ty),+ $(,)?) => {$ (
            impl RedisArg for $number {
                fn append_to(&self, args: &mut Vec<Vec<u8>>) {
                    args.push(self.to_string().into_bytes());
                }
            }
        )+ };
    }

    number_args!(
        i8, i16, i32, i64, i128, isize, u8, u16, u32, u64, u128, usize
    );

    impl RedisArg for bool {
        fn append_to(&self, args: &mut Vec<Vec<u8>>) {
            args.push(if *self { b"1".to_vec() } else { b"0".to_vec() });
        }
    }

    pub struct Cmd {
        name: String,
        args: Vec<Vec<u8>>,
    }

    pub fn cmd(name: &str) -> Cmd {
        Cmd {
            name: name.to_owned(),
            args: Vec::new(),
        }
    }

    impl Cmd {
        pub fn arg(&mut self, arg: impl RedisArg) -> &mut Self {
            arg.append_to(&mut self.args);
            self
        }

        fn request(&self) -> Request {
            let mut request = Request::new(&self.name);
            for arg in &self.args {
                request = request.arg(arg);
            }
            request
        }

        pub async fn query_async<T: FromRedisValue>(
            &self,
            connection: &mut MultiplexedConnection,
        ) -> Result<T, redis_transport::Error> {
            run_shared(connection, self.request()).await
        }
    }

    #[derive(Default)]
    pub struct Pipeline {
        commands: Vec<(Cmd, bool)>,
    }

    pub fn pipe() -> Pipeline {
        Pipeline::default()
    }

    impl Pipeline {
        pub fn cmd(&mut self, name: &str) -> &mut Self {
            self.commands.push((cmd(name), false));
            self
        }

        pub fn arg(&mut self, arg: impl RedisArg) -> &mut Self {
            self.commands
                .last_mut()
                .expect("pipeline command before argument")
                .0
                .arg(arg);
            self
        }

        pub fn ignore(&mut self) -> &mut Self {
            self.commands
                .last_mut()
                .expect("pipeline command before ignore")
                .1 = true;
            self
        }

        pub async fn query_async<T: FromRedisValue>(
            &self,
            connection: &mut MultiplexedConnection,
        ) -> Result<T, redis_transport::Error> {
            let Some((first, _)) = self.commands.first() else {
                return Err(refused("empty Redis pipeline"));
            };
            let mut request = first.request();
            for (command, _) in self.commands.iter().skip(1) {
                request = request.and(&command.name);
                for arg in &command.args {
                    request = request.arg(arg);
                }
            }
            let reply = connection.run_leased_reply(request).await?;
            let mut values = reply.values();
            let mut selected = None;
            for ((_, ignored), value) in self.commands.iter().zip(&mut values) {
                if *ignored {
                    <()>::decode(value)?;
                } else if selected.replace(value).is_some() {
                    return Err(refused("fixture pipeline expects one returned answer"));
                }
            }
            match selected {
                Some(value) => T::decode(value),
                None => T::decode(reply.value()),
            }
        }
    }

    pub struct Script {
        source: String,
    }

    impl Script {
        pub fn new(source: &str) -> Self {
            Self {
                source: source.to_owned(),
            }
        }

        pub fn key(&self, key: impl RedisArg) -> ScriptInvocation {
            let mut invocation = ScriptInvocation {
                source: self.source.clone(),
                keys: Vec::new(),
                args: Vec::new(),
            };
            key.append_to(&mut invocation.keys);
            invocation
        }
    }

    pub struct ScriptInvocation {
        source: String,
        keys: Vec<Vec<u8>>,
        args: Vec<Vec<u8>>,
    }

    impl ScriptInvocation {
        pub fn key(&mut self, key: impl RedisArg) -> &mut Self {
            key.append_to(&mut self.keys);
            self
        }

        pub fn arg(&mut self, arg: impl RedisArg) -> &mut Self {
            arg.append_to(&mut self.args);
            self
        }

        pub async fn invoke_async<T: FromRedisValue>(
            &self,
            connection: &mut MultiplexedConnection,
        ) -> Result<T, redis_transport::Error> {
            let mut request = Request::new("EVAL")
                .arg(&self.source)
                .number(i64::try_from(self.keys.len()).unwrap_or(i64::MAX));
            for key in &self.keys {
                request = request.arg(key);
            }
            for arg in &self.args {
                request = request.arg(arg);
            }
            run_shared(connection, request).await
        }
    }

    pub trait AsyncCommands {
        async fn get<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error>;

        async fn set<K: RedisArg, V: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            value: V,
        ) -> Result<T, redis_transport::Error>;

        async fn hget<K: RedisArg, F: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            field: F,
        ) -> Result<T, redis_transport::Error>;

        async fn hset<K: RedisArg, F: RedisArg, V: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            field: F,
            value: V,
        ) -> Result<T, redis_transport::Error>;

        async fn hdel<K: RedisArg, F: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            field: F,
        ) -> Result<T, redis_transport::Error>;

        async fn del<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error>;

        async fn incr<K: RedisArg, N: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            amount: N,
        ) -> Result<T, redis_transport::Error>;

        async fn ttl<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error>;

        async fn exists<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error>;

        async fn pttl<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error>;

        async fn sadd<K: RedisArg, M: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            member: M,
        ) -> Result<T, redis_transport::Error>;

        async fn srem<K: RedisArg, M: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            member: M,
        ) -> Result<T, redis_transport::Error>;

        async fn smembers<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error>;

        async fn sismember<K: RedisArg, M: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            member: M,
        ) -> Result<T, redis_transport::Error>;

        async fn keys<K: RedisArg, T: FromRedisValue>(
            &mut self,
            pattern: K,
        ) -> Result<T, redis_transport::Error>;
    }

    impl AsyncCommands for MultiplexedConnection {
        async fn get<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error> {
            cmd("GET").arg(key).query_async(self).await
        }

        async fn set<K: RedisArg, V: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            value: V,
        ) -> Result<T, redis_transport::Error> {
            cmd("SET").arg(key).arg(value).query_async(self).await
        }

        async fn hget<K: RedisArg, F: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            field: F,
        ) -> Result<T, redis_transport::Error> {
            cmd("HGET").arg(key).arg(field).query_async(self).await
        }

        async fn hset<K: RedisArg, F: RedisArg, V: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            field: F,
            value: V,
        ) -> Result<T, redis_transport::Error> {
            cmd("HSET")
                .arg(key)
                .arg(field)
                .arg(value)
                .query_async(self)
                .await
        }

        async fn hdel<K: RedisArg, F: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            field: F,
        ) -> Result<T, redis_transport::Error> {
            cmd("HDEL").arg(key).arg(field).query_async(self).await
        }

        async fn del<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error> {
            cmd("DEL").arg(key).query_async(self).await
        }

        async fn incr<K: RedisArg, N: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            amount: N,
        ) -> Result<T, redis_transport::Error> {
            cmd("INCRBY").arg(key).arg(amount).query_async(self).await
        }

        async fn ttl<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error> {
            cmd("TTL").arg(key).query_async(self).await
        }

        async fn exists<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error> {
            cmd("EXISTS").arg(key).query_async(self).await
        }

        async fn pttl<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error> {
            cmd("PTTL").arg(key).query_async(self).await
        }

        async fn sadd<K: RedisArg, M: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            member: M,
        ) -> Result<T, redis_transport::Error> {
            cmd("SADD").arg(key).arg(member).query_async(self).await
        }

        async fn srem<K: RedisArg, M: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            member: M,
        ) -> Result<T, redis_transport::Error> {
            cmd("SREM").arg(key).arg(member).query_async(self).await
        }

        async fn smembers<K: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
        ) -> Result<T, redis_transport::Error> {
            cmd("SMEMBERS").arg(key).query_async(self).await
        }

        async fn sismember<K: RedisArg, M: RedisArg, T: FromRedisValue>(
            &mut self,
            key: K,
            member: M,
        ) -> Result<T, redis_transport::Error> {
            cmd("SISMEMBER")
                .arg(key)
                .arg(member)
                .query_async(self)
                .await
        }

        async fn keys<K: RedisArg, T: FromRedisValue>(
            &mut self,
            pattern: K,
        ) -> Result<T, redis_transport::Error> {
            cmd("KEYS").arg(pattern).query_async(self).await
        }
    }
}
