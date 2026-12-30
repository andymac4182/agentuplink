fn main() {
    let phase = tunnel_child_process::ChildPhase::Running;
    let next = phase.on_event(tunnel_child_process::ChildTransition::KillRequested);
    assert_eq!(next, Ok(tunnel_child_process::ChildPhase::KillRequested));
    let _ = tunnel_child_process::PhaseCell::default();
    let _ = tunnel_child_process::ChildCounters::default();
    let _: Option<tunnel_child_process::ProcessSpec<'_>> = None;
    let _: Option<tunnel_child_process::SupervisedChild> = None;
    let _: Option<tunnel_child_process::StdioChild> = None;
    let _ = tunnel_child_process::ChildEnd::<()>::OversizedLine;
    let _ = tunnel_child_process::DrainStream::Stderr;
    let _: usize = tunnel_child_process::STDIN_QUEUE + tunnel_child_process::STDOUT_QUEUE;
    let _ = tunnel_child_process::spawn_process_group;
    let _ = tunnel_child_process::supervise;
}
