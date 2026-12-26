//! The one summary of agent work a phone shows, as
//! `agentActivityAggregate.ts` builds it.

use chrono::{DateTime, Duration, Utc};

use crate::contract::{
    time::parse_iso,
    wire::{ActivityAggregate, ActivityRow, AgentActivityState, Phase},
};

/// No state is shown longer than this after its update.
pub const MAX_TTL_HOURS: i64 = 24;
const RUNNING_TTL_HOURS: i64 = 2;
const TERMINAL_TTL_MINUTES: i64 = 15;
const MAX_ROWS: usize = 5;
const MAX_TEXT: usize = 120;
const MAX_LINK: usize = 512;

/// `None` when there is nothing to show.
pub fn aggregate(states: &[AgentActivityState], now: DateTime<Utc>) -> Option<ActivityAggregate> {
    let mut active: Vec<&AgentActivityState> = states
        .iter()
        .filter(|state| !state.phase.is_terminal() && !is_expired(state, now))
        .collect();
    let mut finished: Vec<&AgentActivityState> = states
        .iter()
        .filter(|state| state.phase.is_terminal() && is_recent(state, now))
        .collect();
    finished.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));

    if active.is_empty() {
        let newest = finished.first()?;
        return Some(ActivityAggregate {
            title: "T3 Code",
            subtitle: if newest.phase == Phase::Failed {
                "Agent work failed"
            } else {
                "Agent work completed"
            },
            active_count: 0,
            updated_at: newest.updated_at.to_string(),
            activities: finished.iter().take(MAX_ROWS).map(|s| row(s)).collect(),
        });
    }
    let updated_at = active
        .iter()
        .chain(&finished)
        .map(|state| state.updated_at.as_str())
        .max()?
        .to_owned();
    active.sort_by_key(|state| priority(state.phase));
    Some(ActivityAggregate {
        title: "T3 Code",
        subtitle: "Agent work in progress",
        active_count: active.len(),
        updated_at,
        activities: active
            .into_iter()
            .chain(finished)
            .take(MAX_ROWS)
            .map(row)
            .collect(),
    })
}

/// Whether an agent works, and does not wait for a person.
pub fn is_working(states: &[AgentActivityState], now: DateTime<Utc>) -> bool {
    states.iter().any(|state| {
        matches!(state.phase, Phase::Starting | Phase::Running) && !is_expired(state, now)
    })
}

fn is_expired(state: &AgentActivityState, now: DateTime<Utc>) -> bool {
    let hours = match state.phase {
        Phase::Running | Phase::Starting => RUNNING_TTL_HOURS,
        _ => MAX_TTL_HOURS,
    };
    parse_iso(&state.updated_at).is_none_or(|at| now > at + Duration::hours(hours))
}

fn is_recent(state: &AgentActivityState, now: DateTime<Utc>) -> bool {
    parse_iso(&state.updated_at)
        .is_some_and(|at| now - at <= Duration::minutes(TERMINAL_TTL_MINUTES))
}

fn priority(phase: Phase) -> u8 {
    match phase {
        Phase::WaitingForApproval | Phase::WaitingForInput => 0,
        Phase::Failed => 1,
        Phase::Starting | Phase::Running => 2,
        Phase::Completed | Phase::Stale => 3,
    }
}

fn row(state: &AgentActivityState) -> ActivityRow {
    ActivityRow {
        environment_id: state.environment_id.to_string(),
        thread_id: state.thread_id.to_string(),
        project_title: truncate(&state.project_title, MAX_TEXT),
        thread_title: truncate(&state.thread_title, MAX_TEXT),
        model_title: truncate(&state.model_title, MAX_TEXT),
        phase: state.phase,
        status: match state.phase {
            Phase::WaitingForApproval => "Approval",
            Phase::WaitingForInput => "Input",
            Phase::Completed => "Done",
            Phase::Failed => "Failed",
            Phase::Starting => "Connecting",
            Phase::Running => "Working",
            Phase::Stale => "Waiting",
        },
        updated_at: state.updated_at.to_string(),
        deep_link: deep_link(&state.deep_link),
    }
}

/// An in-app path, never another site.
fn deep_link(value: &str) -> String {
    if !value.starts_with('/') || value.starts_with("//") {
        return "/".to_owned();
    }
    truncate(value, MAX_LINK)
}

/// At most `max` UTF-16 units, as the phones count them.
fn truncate(value: &str, max: usize) -> String {
    if value.encode_utf16().count() <= max {
        return value.to_owned();
    }
    let mut kept = String::new();
    let mut units = 0;
    for c in value.chars() {
        units += c.len_utf16();
        if units > max - 3 {
            break;
        }
        kept.push(c);
    }
    format!("{}...", kept.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{text::Text, time::iso};

    fn state(thread: &str, phase: Phase, updated_at: DateTime<Utc>) -> AgentActivityState {
        let text = |value: &str| Text::new(value).unwrap();
        AgentActivityState {
            environment_id: text("e"),
            thread_id: text(thread),
            project_title: text("Project"),
            thread_title: text(thread),
            phase,
            headline: text("h"),
            detail: None,
            model_title: text("m"),
            updated_at: text(&iso(updated_at)),
            deep_link: text("//elsewhere.test"),
        }
    }

    #[test]
    fn questions_come_first_and_dead_work_drops_out() {
        let now = Utc::now();
        let states = [
            state("running", Phase::Running, now),
            state("dead", Phase::Running, now - Duration::hours(3)),
            state("asks", Phase::WaitingForApproval, now - Duration::hours(3)),
            state("done", Phase::Completed, now - Duration::minutes(5)),
            state("old", Phase::Completed, now - Duration::minutes(16)),
        ];
        let shown = aggregate(&states, now).unwrap();
        let threads: Vec<_> = shown
            .activities
            .iter()
            .map(|r| r.thread_id.as_str())
            .collect();
        assert_eq!(threads, ["asks", "running", "done"]);
        assert_eq!(shown.active_count, 2);
        assert_eq!(shown.subtitle, "Agent work in progress");
        assert_eq!(shown.activities[0].deep_link, "/");
    }

    #[test]
    fn finished_work_shows_for_a_quarter_of_an_hour() {
        let now = Utc::now();
        let failed = [state("f", Phase::Failed, now - Duration::minutes(1))];
        assert_eq!(
            aggregate(&failed, now).unwrap().subtitle,
            "Agent work failed"
        );
        assert!(aggregate(&failed, now + Duration::minutes(15)).is_none());
        assert!(aggregate(&[], now).is_none());
    }

    #[test]
    fn long_text_is_cut_between_characters() {
        let cut = truncate(&"😀".repeat(100), MAX_TEXT);
        assert!(cut.ends_with("..."));
        assert!(cut.encode_utf16().count() <= MAX_TEXT);
    }
}
