//! Where each program runs. `scripts/path-bench.py` makes four network
//! namespaces that share two networks: one without delay, and the link that
//! is measured. Node 1 has the caller, Redis and the authority, nodes 2 and 3
//! a relay each, and node 4 the exit node and its service.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::Command,
};

/// A connection that can take the slow link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Leg {
    Caller,
    Relay,
    Exit,
}

#[derive(Clone, Debug)]
pub struct Network {
    /// What the names of the namespaces start with.
    pub tag: String,
    pub far: Vec<Leg>,
}

impl Network {
    pub fn address(&self, leg: Leg, node: u16, port: u16) -> SocketAddr {
        SocketAddr::from((Self::host(self.far.contains(&leg), node), port))
    }

    /// 10.77 is the link, 10.78 the network without delay.
    fn host(far: bool, node: u16) -> Ipv4Addr {
        let node = u8::try_from(node).unwrap_or(0);
        Ipv4Addr::new(10, if far { 77 } else { 78 }, 0, node)
    }

    pub fn both(node: u16) -> [String; 2] {
        [true, false].map(|far| Self::host(far, node).to_string())
    }

    /// Run `program` at a node.
    pub fn command(&self, node: u16, program: &Path) -> Command {
        let mut command = Command::new("ip");
        let space = format!("{}{}", self.tag, node - 1);
        command.args(["netns", "exec", &space]).arg(program);
        command
    }
}
