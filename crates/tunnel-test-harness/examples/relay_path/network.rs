//! Where each program runs. `scripts/path-bench.py` makes four network
//! namespaces that share two networks: one without delay, and the link that
//! is measured. Node 1 has the caller, Redis and the authority, nodes 2 and 3
//! a relay each, and node 4 the exit node and its service.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::{Command, Stdio},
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
    /// The addresses of nodes 2 and 3 on the link, if not those of 10.77.
    pub link: Vec<Ipv4Addr>,
    /// A command that runs another on the host with nodes 3 and 4, as root.
    /// Empty when all nodes are on this host.
    pub second_host: Vec<String>,
}

/// What the programs of one name use at a node.
#[derive(Clone, Copy, Debug, Default)]
pub struct Used {
    pub cpu_seconds: f64,
    pub mib: u64,
}

impl Network {
    pub fn address(&self, leg: Leg, node: u16, port: u16) -> SocketAddr {
        SocketAddr::from((self.host(self.far.contains(&leg), node), port))
    }

    /// 10.77 is the link, 10.78 the network without delay.
    fn host(&self, far: bool, node: u16) -> Ipv4Addr {
        if far && let Some(address) = self.link.get(usize::from(node) - 2) {
            return *address;
        }
        let node = u8::try_from(node).unwrap_or(0);
        Ipv4Addr::new(10, if far { 77 } else { 78 }, 0, node)
    }

    pub fn both(&self, node: u16) -> [String; 2] {
        [true, false].map(|far| self.host(far, node).to_string())
    }

    /// Whether this node is on the second host.
    pub fn is_second(&self, node: u16) -> bool {
        node > 2 && !self.second_host.is_empty()
    }

    /// Run `program` on the host of a node.
    fn on_host(&self, node: u16, program: &str) -> Command {
        match self.second_host.split_first() {
            Some((first, rest)) if self.is_second(node) => {
                let mut command = Command::new(first);
                command.args(rest).arg(program);
                command
            }
            _ => Command::new(program),
        }
    }

    fn space(&self, node: u16) -> String {
        format!("{}{}", self.tag, node - 1)
    }

    /// Run `program` at a node.
    pub fn command(&self, node: u16, program: &Path) -> Command {
        let log = std::env::var("PATH_LOG").unwrap_or_else(|_| "warn".to_owned());
        let mut command = self.on_host(node, "ip");
        command
            .args(["netns", "exec", &self.space(node), "env"])
            .arg(format!("RUST_LOG={log}"))
            .arg(program);
        command
    }

    /// Give the second host the files that were written here.
    pub fn share(&self, directory: &Path) -> Result<(), String> {
        if !self.is_second(3) {
            return Ok(());
        }
        let text = |error: std::io::Error| error.to_string();
        let mut pack = Command::new("tar")
            .args(["-C", "/", "-c"])
            .arg(directory.strip_prefix("/").unwrap_or(directory))
            .stdout(Stdio::piped())
            .spawn()
            .map_err(text)?;
        let files = pack.stdout.take().ok_or("no files")?;
        let unpacked = self
            .on_host(3, "tar")
            .args(["-C", "/", "-x"])
            .stdin(files)
            .status()
            .map_err(text)?;
        let packed = pack.wait().map_err(text)?;
        if packed.success() && unpacked.success() {
            Ok(())
        } else {
            Err("the second host did not get the files".to_owned())
        }
    }

    /// What the programs with this name use at a node.
    pub fn used(&self, node: u16, program: &str) -> Used {
        let script = format!(
            "'for p in $(ip netns pids {}); do cat /proc/$p/stat; grep VmRSS: /proc/$p/status; done'",
            self.space(node)
        );
        let script = if self.is_second(node) {
            // Another shell on the way takes one pair of quotes.
            script
        } else {
            script.trim_matches('\'').to_owned()
        };
        let output = self.on_host(node, "sh").arg("-c").arg(script).output();
        let output = output.map(|it| it.stdout).unwrap_or_default();
        // Linux keeps 15 characters of a program's name.
        let name = format!("({})", &program[..program.len().min(15)]);
        let (mut used, mut counts) = (Used::default(), false);
        for line in String::from_utf8_lossy(&output).lines() {
            if let Some(kib) = line.strip_prefix("VmRSS:") {
                if counts {
                    let kib = kib.split_whitespace().next().unwrap_or_default();
                    used.mib += kib.parse::<u64>().unwrap_or(0) / 1_024;
                }
            } else {
                counts = line.contains(&name);
                if counts {
                    used.cpu_seconds += cpu_seconds(line);
                }
            }
        }
        used
    }
}

/// Of one line of `/proc/PID/stat`.
pub fn cpu_seconds(stat: &str) -> f64 {
    let fields: Vec<_> = stat.rsplit(") ").next().unwrap_or("").split(' ').collect();
    let ticks = |index: usize| fields.get(index).and_then(|it| it.parse::<f64>().ok());
    (ticks(11).unwrap_or(0.0) + ticks(12).unwrap_or(0.0)) / 100.0
}
