//! Open-loop, paced 1 KiB echoes over a fixed population of pooled H3 links.
//! Only completed, byte-verified responses count. Retain the same handles
//! throughout, so reconnects cannot hide a lost connection.

use std::{error::Error, time::Duration};
use tokio::{
    task::{JoinError, JoinSet},
    time::{Instant, sleep, sleep_until, timeout},
};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// A validated, finite open-loop schedule shared by both peer implementations.
#[derive(Debug)]
pub struct Load {
    links: usize,
    dials: usize,
    idle: usize,
    warmup: usize,
    seconds: usize,
    offered: usize,
    minimum: usize,
    in_flight: usize,
}

impl Load {
    /// Read PEER_LINKS, PEER_DIALS, PEER_IDLE_SECONDS, PEER_WARMUP_SECONDS,
    /// PEER_SECONDS, PEER_RPS, PEER_MIN_RPS and PEER_IN_FLIGHT.
    pub fn configured() -> TestResult<Self> {
        fn setting(name: &str, default: usize) -> TestResult<usize> {
            match std::env::var(name) {
                Ok(value) => value.parse().map_err(|_| format!("invalid {name}").into()),
                Err(std::env::VarError::NotPresent) => Ok(default),
                Err(error) => Err(error.into()),
            }
        }
        let load = Self {
            links: setting("PEER_LINKS", 20_000)?,
            dials: setting("PEER_DIALS", 8)?,
            idle: setting("PEER_IDLE_SECONDS", 12)?,
            warmup: setting("PEER_WARMUP_SECONDS", 5)?,
            seconds: setting("PEER_SECONDS", 60)?,
            offered: setting("PEER_RPS", 11_000)?,
            minimum: setting("PEER_MIN_RPS", 10_000)?,
            in_flight: setting("PEER_IN_FLIGHT", 256)?,
        };
        load.validate()?;
        println!("peer capacity {load:?}");
        Ok(load)
    }

    fn validate(&self) -> TestResult {
        if !(1..=32_768).contains(&self.links)
            || !(1..=256).contains(&self.dials)
            || !(1..=4096).contains(&self.in_flight)
            || !(1..=self.offered).contains(&self.minimum)
            || !(1..=3600).contains(&self.seconds)
            || self.idle.max(self.warmup) > 3600
            || self.offered.saturating_mul(self.seconds.max(self.warmup)) > 10_000_000
            || self.offered.saturating_mul(self.seconds) < self.links
        {
            return Err(format!("invalid or insufficient load: {self:?}").into());
        }
        Ok(())
    }

    /// Size both the listener and the client pool for this population.
    pub fn links(&self) -> usize {
        self.links
    }

    /// Open a distinct link per index, check it with an echo, then hold all
    /// handles through idle, warmup and the measured window. The callback
    /// must verify the response status, entire echoed body and end of stream.
    /// The fixture owner shuts down its client and listener after this returns.
    pub async fn run<Link, Dial, Echo, E>(
        &self,
        dial: impl Fn(usize) -> Dial,
        echo: impl Fn(Link, Vec<u8>) -> Echo + Clone + Send + 'static,
        observe: impl Fn() -> Population,
    ) -> TestResult
    where
        Link: Clone + Send + 'static,
        Dial: Future<Output = Result<Link, E>> + Send + 'static,
        Echo: Future<Output = Result<(), E>> + Send + 'static,
        E: Error + Send + Sync + 'static,
    {
        let started = Instant::now();
        let template: Vec<_> = (0..128_u64).flat_map(u64::to_le_bytes).collect();
        let mut links = Vec::with_capacity(self.links);
        let mut opening: JoinSet<TestResult<Link>> = JoinSet::new();
        let mut next = 0;
        while links.len() < self.links {
            while next < self.links && opening.len() < self.dials {
                let connecting = dial(next);
                let probe = echo.clone();
                let body = template.clone();
                opening.spawn(async move {
                    let handle = connecting.await?;
                    timeout(Duration::from_secs(5), probe(handle.clone(), body)).await??;
                    Ok(handle)
                });
                next += 1;
            }
            links.push(opening.join_next().await.expect("pending dial")??);
            if links.len().is_multiple_of(2500) {
                println!(
                    "peer setup ready={} target={} elapsed_s={:.3}",
                    links.len(),
                    self.links,
                    started.elapsed().as_secs_f64()
                );
            }
        }
        observe().check(self.links)?;
        println!(
            "cost idle links={} setup_s={:.3}",
            links.len(),
            started.elapsed().as_secs_f64()
        );
        sleep(Duration::from_secs(self.idle as u64)).await;
        println!("cost warmup");
        observe().check(self.links)?;
        if self
            .drive(&links, &template, &echo, self.warmup)
            .await
            .errors
            != 0
        {
            return Err("peer error during warmup".into());
        }
        println!("cost active");
        let mut active = self.drive(&links, &template, &echo, self.seconds).await;
        active.report(self);
        observe().check(self.links)?;
        if !active.meets(self.minimum) {
            return Err("peer error, missing link coverage or insufficient per-second rate".into());
        }
        Ok(())
    }

    async fn drive<Link: Clone, Echo, E>(
        &self,
        links: &[Link],
        template: &[u8],
        echo: &impl Fn(Link, Vec<u8>) -> Echo,
        seconds: usize,
    ) -> Window
    where
        Echo: Future<Output = Result<(), E>> + Send + 'static,
        E: Error + Send + Sync + 'static,
    {
        let mut window = Window::new(seconds, links.len());
        let mut workers = JoinSet::new();
        let start = Instant::now();
        let end = start + Duration::from_secs(seconds as u64);
        for sequence in 0..self.offered * seconds {
            // Include time spent waiting for room in scheduled-to-response latency.
            let due = start + Duration::from_secs_f64(sequence as f64 / self.offered as f64);
            if Instant::now() < due {
                sleep_until(due).await;
            }
            if workers.len() == self.in_flight {
                window.record(workers.join_next().await.expect("pending exchange"));
            }
            if Instant::now() >= end {
                break;
            }
            let link = sequence % links.len();
            let mut body = template.to_vec();
            body[..8].copy_from_slice(&(sequence as u64).to_le_bytes());
            let request = echo(links[link].clone(), body);
            window.issued += 1;
            workers.spawn(async move {
                timeout(Duration::from_secs(5), request).await??;
                let now = Instant::now();
                Ok(Completion {
                    link,
                    elapsed: now.duration_since(start),
                    latency: now.saturating_duration_since(due),
                })
            });
        }
        while let Some(joined) = workers.join_next().await {
            window.record(joined);
        }
        sleep_until(end).await;
        window
    }
}

/// Server observations at a phase boundary, with cumulative counters from
/// this fixture's fresh endpoint.
#[derive(Clone, Copy)]
pub struct Population {
    pub open: usize,
    pub accepted_handshakes: u64,
    pub registered: usize,
    pub failed_streams: u64,
}

impl Population {
    // A stable open count alone could conceal churn. With exactly this many
    // accepted handshakes, every live connection is an original.
    fn check(self, count: usize) -> TestResult {
        println!(
            "peer open={} accepted_handshakes={} registered={} failed_streams={}",
            self.open, self.accepted_handshakes, self.registered, self.failed_streams
        );
        if self.open != count
            || self.accepted_handshakes != count as u64
            || self.registered != count
            || self.failed_streams != 0
        {
            return Err(
                format!("expected {count} original live peers with no failed streams").into(),
            );
        }
        Ok(())
    }
}

struct Completion {
    link: usize,
    elapsed: Duration,
    latency: Duration,
}

struct Window {
    per_second: Vec<usize>,
    seen: Vec<bool>,
    latency_us: Vec<u32>,
    issued: usize,
    drained: usize,
    errors: usize,
}

impl Window {
    fn new(seconds: usize, links: usize) -> Self {
        Self {
            per_second: vec![0; seconds],
            seen: vec![false; links],
            latency_us: Vec::new(),
            issued: 0,
            drained: 0,
            errors: 0,
        }
    }

    fn record(&mut self, joined: Result<TestResult<Completion>, JoinError>) {
        match joined.unwrap_or_else(|error| Err(error.into())) {
            Ok(done) => match self.per_second.get_mut(done.elapsed.as_secs() as usize) {
                Some(bin) => {
                    *bin += 1;
                    self.seen[done.link] = true;
                    self.latency_us
                        .push(done.latency.as_micros().min(u32::MAX.into()) as u32);
                }
                None => self.drained += 1,
            },
            Err(error) => {
                if self.errors == 0 {
                    eprintln!("first peer request failure: {error}");
                }
                self.errors += 1;
            }
        }
    }

    fn meets(&self, minimum: usize) -> bool {
        self.errors == 0
            && self.seen.iter().all(|seen| *seen)
            && self.per_second.iter().all(|count| *count >= minimum)
    }

    fn report(&mut self, load: &Load) {
        let completed = self.latency_us.len();
        let seconds = self.per_second.len();
        println!("cost done echoes={completed} seconds={seconds}");
        self.latency_us.sort_unstable();
        let percentile = |p: usize| {
            self.latency_us
                .get((completed * p).div_ceil(100).saturating_sub(1))
                .copied()
                .unwrap_or(0)
        };
        println!(
            "peer issued={} unsent={} errors={} answered_after_window={} unique_links={} rps={:.2} slowest_second={} scheduled_to_response_us p50={} p95={} p99={} max={}",
            self.issued,
            seconds * load.offered - self.issued,
            self.errors,
            self.drained,
            self.seen.iter().filter(|seen| **seen).count(),
            completed as f64 / seconds as f64,
            self.per_second.iter().min().unwrap(),
            percentile(50),
            percentile(95),
            percentile(99),
            percentile(100)
        );
        println!("peer completed_per_second={:?}", self.per_second);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_unreachable_or_unbounded_schedules() {
        let mut load = Load {
            links: 20_000,
            dials: 8,
            idle: 12,
            warmup: 5,
            seconds: 60,
            offered: 11_000,
            minimum: 10_000,
            in_flight: 256,
        };
        assert!(load.validate().is_ok());
        load.seconds = 1;
        assert!(load.validate().is_err()); // not enough requests to visit every link
        load.seconds = 60;
        load.minimum = load.offered + 1;
        assert!(load.validate().is_err());
        load.offered = usize::MAX;
        assert!(load.validate().is_err());
        load.offered = load.minimum;
        load.in_flight = 0;
        assert!(load.validate().is_err());
    }

    #[test]
    fn stable_count_does_not_mask_replacement_or_failed_streams() {
        let healthy = Population {
            open: 2,
            accepted_handshakes: 2,
            registered: 2,
            failed_streams: 0,
        };
        assert!(healthy.check(2).is_ok());
        for bad in [
            Population { open: 1, ..healthy },
            Population {
                accepted_handshakes: 3,
                ..healthy
            },
            Population {
                registered: 1,
                ..healthy
            },
            Population {
                failed_streams: 1,
                ..healthy
            },
        ] {
            assert!(bad.check(2).is_err());
        }
    }

    #[test]
    fn capacity_requires_every_second_and_link_and_excludes_drain() {
        let mut window = Window::new(3, 2);
        let done = |link, millis| {
            Ok(Ok(Completion {
                link,
                elapsed: Duration::from_millis(millis),
                latency: Duration::from_micros(500),
            }))
        };
        window.record(done(0, 999));
        window.record(done(0, 2999));
        window.record(done(1, 3000));
        assert_eq!(window.per_second, [1, 0, 1]);
        assert_eq!(window.drained, 1);
        assert_eq!(window.seen, [true, false]);
        assert!(!window.meets(1));
        window.record(done(0, 1000));
        assert!(!window.meets(1));
        window.record(done(1, 2000));
        assert!(window.meets(1));
        assert!(!window.meets(2));
        window.record(Ok(Err("failed".into())));
        assert!(!window.meets(1));
    }
}
