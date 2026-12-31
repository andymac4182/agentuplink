use super::connector::Connector;

/// Catalog lanes now have one native Redis transport.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Over {
    Transport,
}

impl Over {
    pub(super) fn connector(self, redis_url: &str) -> Connector {
        let _ = self;
        Connector::transport(redis_url, None).expect("valid fake Redis URL")
    }
}

/// Runs each `async fn name(over: Over)` through the catalog's transport.
macro_rules! with_each_carrier {
    (#[$test:meta] $($name:ident,)*) => {
        mod over_the_transport {
            $(#[$test]
            async fn $name() { super::$name(super::Over::Transport).await })*
        }
    };
}
pub(super) use with_each_carrier;
