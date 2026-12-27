/// For tests that a lane has to pass whatever carries its commands.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Over {
    RedisRs,
    Transport,
}

/// Runs each `async fn name(over: Over)` with both.
macro_rules! with_each_carrier {
    (#[$test:meta] $($name:ident,)*) => {
        mod over_redis_rs {
            $(#[$test]
            async fn $name() { super::$name(super::Over::RedisRs).await })*
        }
        mod over_the_transport {
            $(#[$test]
            async fn $name() { super::$name(super::Over::Transport).await })*
        }
    };
}
pub(super) use with_each_carrier;
