use std::any::Any;
use std::cmp;
use std::sync::Arc;

use super::{BASE_DATAGRAM_SIZE, Controller, ControllerFactory};
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

/// CUBIC Constants.
///
/// These are recommended value in RFC8312.
const BETA_CUBIC: f64 = 0.7;

const C: f64 = 0.4;

/// CUBIC State Variables.
///
/// We need to keep those variables across the connection.
/// k, w_max are described in the RFC.
#[derive(Debug, Default, Clone)]
pub(super) struct State {
    k: f64,

    w_max: f64,

    // Store cwnd increment during congestion avoidance.
    cwnd_inc: u64,
}

/// CUBIC Functions.
///
/// Note that these calculations are based on a count of cwnd as bytes,
/// not packets.
/// Unit of t (duration) and RTT are based on seconds (f64).
impl State {
    // K = cbrt(w_max * (1 - beta_cubic) / C) (Eq. 2)
    fn cubic_k(&self, max_datagram_size: u64) -> f64 {
        let w_max = self.w_max / max_datagram_size as f64;
        (w_max * (1.0 - BETA_CUBIC) / C).cbrt()
    }

    // W_cubic(t) = C * (t - K)^3 - w_max (Eq. 1)
    fn w_cubic(&self, t: Duration, max_datagram_size: u64) -> f64 {
        let w_max = self.w_max / max_datagram_size as f64;

        (C * (t.as_secs_f64() - self.k).powi(3) + w_max) * max_datagram_size as f64
    }

    // W_est(t) = w_max * beta_cubic + 3 * (1 - beta_cubic) / (1 + beta_cubic) *
    // (t / RTT) (Eq. 4)
    fn w_est(&self, t: Duration, rtt: Duration, max_datagram_size: u64) -> f64 {
        let w_max = self.w_max / max_datagram_size as f64;
        (w_max * BETA_CUBIC
            + 3.0 * (1.0 - BETA_CUBIC) / (1.0 + BETA_CUBIC) * t.as_secs_f64() / rtt.as_secs_f64())
            * max_datagram_size as f64
    }
}

/// The RFC8312 congestion controller, as widely used for TCP
#[derive(Debug, Clone)]
pub struct Cubic {
    config: Arc<CubicConfig>,
    /// Maximum number of bytes in flight that may be sent.
    window: u64,
    /// Slow start threshold in bytes. When the congestion window is below ssthresh, the mode is
    /// slow start and the window grows by the number of bytes acknowledged.
    ssthresh: u64,
    /// The time when QUIC first detects a loss, causing it to enter recovery. When a packet sent
    /// after this time is acknowledged, QUIC exits recovery.
    recovery_start_time: Option<Instant>,
    cubic_state: State,
    current_mtu: u64,
    trial: Trial,
}

/// What the trial adds.
#[derive(Debug, Clone, Default)]
struct Trial {
    round_end: Option<Instant>,
    /// The quickest answer of this round and of the one before.
    round_rtt: Option<Duration>,
    last_rtt: Option<Duration>,
    samples: u32,
    recent: [Duration; 8],
    /// Conservative slow start of HyStart++ (RFC 9406): its base, and the rounds in it.
    css: Option<(Duration, u32)>,
    min_rtt: Duration,
    acked: u64,
    lost: u64,
    /// Lost share of what was sent, over the last rounds.
    loss: f64,
    undo: Option<(u64, u64, Option<Instant>, State)>,
    /// Bytes on their way when a loss was found, and acknowledged since.
    recovering: Option<(u64, u64)>,
    in_flight: u64,
}

impl Trial {
    /// Nothing queues on the path, and it loses little: the loss says nothing
    /// about how much others send.
    fn idle_path(&self) -> bool {
        let rtt = if super::trial("last") {
            // The last packets to arrive before the loss passed the queue
            // together with what was lost.
            self.recent.iter().copied().min()
        } else {
            self.round_rtt.into_iter().chain(self.last_rtt).min()
        };
        let slack = (self.min_rtt / 50).max(Duration::from_millis(1));
        self.samples_seen() && rtt.is_some_and(|rtt| rtt < self.min_rtt + slack) && self.loss < 0.05
    }

    fn samples_seen(&self) -> bool {
        self.last_rtt.is_some()
    }
}

impl Cubic {
    /// Construct a state using the given `config` and current time `now`
    pub fn new(config: Arc<CubicConfig>, _now: Instant, current_mtu: u16) -> Self {
        Self {
            window: config.initial_window,
            ssthresh: u64::MAX,
            recovery_start_time: None,
            config,
            cubic_state: Default::default(),
            current_mtu: current_mtu as u64,
            trial: Trial::default(),
        }
    }

    /// True once slow start has to end.
    fn on_round(&mut self, now: Instant, sent: Instant, bytes: u64, rtt: &RttEstimator) -> bool {
        let it = &mut self.trial;
        it.min_rtt = rtt.min();
        it.acked += bytes;
        if it.round_end.is_none_or(|end| sent >= end) {
            it.round_end = Some(now);
            it.last_rtt = it.round_rtt.take();
            it.samples = 0;
            let share = it.lost as f64 / (it.lost + it.acked).max(1) as f64;
            // About ten rounds, or fewer where a round has many packets.
            let weight = ((it.lost + it.acked) as f64 / 150_000.0).clamp(0.05, 0.5);
            it.loss += (share - it.loss) * weight;
            (it.acked, it.lost) = (0, 0);
            if let Some((_, rounds)) = &mut it.css {
                *rounds += 1;
                if *rounds >= 5 {
                    it.css = None;
                    return true;
                }
            }
        }
        let sample = now - sent;
        it.recent.rotate_left(1);
        it.recent[7] = sample;
        it.round_rtt = Some(it.round_rtt.map_or(sample, |rtt| rtt.min(sample)));
        it.samples += 1;
        if let (Some(this), Some(last)) = (it.round_rtt, it.last_rtt)
            && it.samples >= 8
        {
            match it.css {
                None => {
                    let limit = (last / 8).clamp(Duration::from_millis(4), Duration::from_millis(16));
                    if this >= last + limit {
                        it.css = Some((this, 0));
                    }
                }
                Some((base, _)) if this < base => it.css = None,
                Some(_) => {}
            }
        }
        false
    }

    fn minimum_window(&self) -> u64 {
        2 * self.current_mtu
    }
}

impl Controller for Cubic {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let brake = self.on_round(now, sent, bytes, rtt);
        if let Some((_, acked)) = &mut self.trial.recovering {
            *acked += bytes;
        }
        if app_limited
            || self
                .recovery_start_time
                .map(|recovery_start_time| sent <= recovery_start_time)
                .unwrap_or(false)
        {
            return;
        }

        if self.window < self.ssthresh {
            // Slow start
            let slower = super::trial("hystart") && self.trial.css.is_some();
            self.window += if slower { bytes / 4 } else { bytes };
            if brake && super::trial("hystart") {
                self.ssthresh = self.window;
            }
        } else {
            // Congestion avoidance.
            let ca_start_time;

            match self.recovery_start_time {
                Some(t) => ca_start_time = t,
                None => {
                    // When we come here without congestion_event() triggered,
                    // initialize congestion_recovery_start_time, w_max and k.
                    ca_start_time = now;
                    self.recovery_start_time = Some(now);

                    self.cubic_state.w_max = self.window as f64;
                    self.cubic_state.k = 0.0;
                }
            }

            let t = now - ca_start_time;

            // w_cubic(t + rtt)
            let w_cubic = self.cubic_state.w_cubic(t + rtt.get(), self.current_mtu);

            // w_est(t)
            let w_est = self.cubic_state.w_est(t, rtt.get(), self.current_mtu);

            let mut cubic_cwnd = self.window;

            if w_cubic < w_est {
                // TCP friendly region.
                cubic_cwnd = cmp::max(cubic_cwnd, w_est as u64);
            } else if cubic_cwnd < w_cubic as u64 {
                // Concave region or convex region use same increment.
                let cubic_inc =
                    (w_cubic - cubic_cwnd as f64) / cubic_cwnd as f64 * self.current_mtu as f64;

                // w_cubic grows cubically with the time since the last congestion
                // event and can exceed `u64::MAX` after a long lossless period.
                cubic_cwnd = cubic_cwnd.saturating_add(cubic_inc as u64);
            }

            // Update the increment and increase cwnd by MSS.
            self.cubic_state.cwnd_inc += cubic_cwnd - self.window;

            // cwnd_inc can be more than 1 MSS in the late stage of max probing.
            // however RFC9002 §7.3.3 (Congestion Avoidance) limits
            // the increase of cwnd to 1 max_datagram_size per cwnd acknowledged.
            if self.cubic_state.cwnd_inc >= self.current_mtu {
                self.window += self.current_mtu;
                self.cubic_state.cwnd_inc = 0;
            }
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if self
            .recovery_start_time
            .map(|recovery_start_time| sent <= recovery_start_time)
            .unwrap_or(false)
        {
            return;
        }

        self.trial.lost += lost_bytes;
        if super::trial("gate") && !is_persistent_congestion && self.trial.idle_path() {
            return;
        }
        self.trial.undo = (!is_persistent_congestion).then(|| {
            (self.window, self.ssthresh, self.recovery_start_time, self.cubic_state.clone())
        });
        self.trial.recovering = Some((self.window.min(self.trial.in_flight), 0));
        self.recovery_start_time = Some(now);
        let window = self.window as f64;

        // Fast convergence lowers W_max first; the 0.7 loss reduction still
        // applies to the old window, not to that already-reduced W_max.
        // https://www.rfc-editor.org/rfc/rfc9438.html#section-4.7
        // https://www.rfc-editor.org/rfc/rfc9438.html#section-4.6
        if window < self.cubic_state.w_max {
            self.cubic_state.w_max = window * (1.0 + BETA_CUBIC) / 2.0;
        } else {
            self.cubic_state.w_max = window;
        }

        self.ssthresh = cmp::max((window * BETA_CUBIC) as u64, self.minimum_window());
        self.window = self.ssthresh;
        self.cubic_state.k = self.cubic_state.cubic_k(self.current_mtu);

        self.cubic_state.cwnd_inc = (self.cubic_state.cwnd_inc as f64 * BETA_CUBIC) as u64;

        if is_persistent_congestion {
            self.recovery_start_time = None;
            self.cubic_state.w_max = self.window as f64;

            // 4.7 Timeout - reduce ssthresh based on BETA_CUBIC
            self.ssthresh = cmp::max(
                (self.window as f64 * BETA_CUBIC) as u64,
                self.minimum_window(),
            );

            self.cubic_state.cwnd_inc = 0;

            self.window = self.minimum_window();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu as u64;
        self.window = self.window.max(self.minimum_window());
    }

    fn window(&self) -> u64 {
        match self.trial.recovering {
            // Proportional rate reduction (RFC 9937): 0.7 packets for each
            // that has arrived, in place of a pause of a third of a round trip.
            Some((start, acked)) if super::trial("prr") => {
                self.window.max(start.saturating_sub(acked * 3 / 10))
            }
            _ => self.window,
        }
    }

    fn on_end_acks(&mut self, _: Instant, in_flight: u64, _: bool, _: Option<u64>) {
        self.trial.in_flight = in_flight;
        if let Some((start, acked)) = self.trial.recovering
            && acked >= start
        {
            self.trial.recovering = None;
        }
    }

    fn on_spurious_congestion_event(&mut self) {
        if let Some((window, ssthresh, since, state)) = self.trial.undo.take()
            && super::trial("undo")
        {
            self.window = self.window.max(window);
            self.ssthresh = ssthresh;
            self.recovery_start_time = since;
            self.cubic_state = state;
        }
    }

    fn metrics(&self) -> super::ControllerMetrics {
        super::ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: Some(self.ssthresh),
            pacing_rate: None,
            ..Default::default()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the `Cubic` congestion controller
#[derive(Debug, Clone)]
pub struct CubicConfig {
    initial_window: u64,
}

impl CubicConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for CubicConfig {
    fn default() -> Self {
        Self {
            initial_window: 14720.clamp(2 * BASE_DATAGRAM_SIZE, 10 * BASE_DATAGRAM_SIZE),
        }
    }
}

impl ControllerFactory for CubicConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        if super::trial("bbr3") {
            let config = Arc::new(super::bbr3::Bbr3Config::default());
            return config.build(now, current_mtu);
        }
        Box::new(Cubic::new(self, now, current_mtu))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_convergence_reduces_w_max_without_double_reducing_window() {
        let now = Instant::now();
        let config = Arc::new(CubicConfig::default());
        let mut cubic = Cubic::new(config, now, BASE_DATAGRAM_SIZE as u16);
        let window = 8 * BASE_DATAGRAM_SIZE;

        cubic.window = window;
        cubic.ssthresh = window;
        cubic.cubic_state.w_max = 12.0 * BASE_DATAGRAM_SIZE as f64;

        cubic.on_congestion_event(now, now + Duration::from_millis(1), false, 0);

        assert_eq!(
            cubic.cubic_state.w_max,
            window as f64 * (1.0 + BETA_CUBIC) / 2.0
        );
        assert_eq!(cubic.ssthresh, (window as f64 * BETA_CUBIC) as u64);
        assert_eq!(cubic.window, cubic.ssthresh);
    }

    #[test]
    fn congestion_avoidance_does_not_overflow_after_long_lossless_period() {
        let now = Instant::now();
        let rtt = RttEstimator::new(Duration::from_millis(100));
        let config = Arc::new(CubicConfig::default());
        let mut cubic = Cubic::new(config, now, BASE_DATAGRAM_SIZE as u16);

        // Put CUBIC directly into congestion avoidance.
        cubic.ssthresh = cubic.window;
        cubic.recovery_start_time = Some(now);
        let window = cubic.window;

        // After ten days without a congestion event, w_cubic exceeds u64::MAX.
        // Before this fix, computing the window increment overflowed.
        let later = now + Duration::from_secs(10 * 24 * 60 * 60);
        cubic.on_ack(later, later, BASE_DATAGRAM_SIZE, false, &rtt);

        assert_eq!(cubic.window, window + BASE_DATAGRAM_SIZE);
    }
}
