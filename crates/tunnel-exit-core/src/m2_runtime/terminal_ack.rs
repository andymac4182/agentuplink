//! Authenticated duplicate of the owner's final HTTP response ACK (M6-C742).
//!
//! On a saturated data carrier the ACK can trail the owner's control proof
//! by seconds. No aspect of an ordinary STREAM_FORGET implies this ACK.

use super::{ClientError, Direction, HTTP_FORWARD_OPERATION, M2Actor, is_recovery_placeholder};
use tunnel_protocol::{
    HttpTerminalAck,
    rotation_control::{StreamForget, TerminalState},
    sequence::Terminal,
};

impl M2Actor {
    /// Session, epoch, stale IDs and identical pending duplicates have
    /// already been handled. Check the extra evidence before the ordinary
    /// close path can discard even unconfirmed input.
    pub(super) fn validate_http_terminal_ack(
        &self,
        forget: &StreamForget,
        ack: HttpTerminalAck,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get(&forget.stream_id) else {
            return Err(ClientError::Protocol(
                "HTTP_STREAM_FORGET requires an admitted stream".to_owned(),
            ));
        };
        let sender = stream.sequence.direction(Direction::ConnectorToRelay);
        // A physical writer can disappear before a previously issued
        // control message arrives. Its stand-in has no generation. The
        // ordered rotation machine still owns the real generation.
        if ack.generation != self.rotation.active_generation()
            || (!is_recovery_placeholder(&self.active.key)
                && ack.generation != self.active.key.generation)
            || !stream.is_http()
            || stream.operation != HTTP_FORWARD_OPERATION
            || stream.operation_id != forget.operation_id
            || !self.config.services.contains_key(&stream.service_id)
            || forget.final_state.send_terminal != Some(TerminalState::Fin)
            || sender.send_terminal() != Some(Terminal::Fin)
            || sender.send_terminal_sequence() != Some(ack.sequence)
            || sender.last_emitted() != ack.sequence
            || sender.sent_bytes() != ack.received_bytes
        {
            return Err(ClientError::Protocol(
                "HTTP_STREAM_FORGET terminal ACK mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    /// Apply only the actual cumulative ACK. As on the data path this
    /// can trim replay, but it cannot clear queued output or prove a
    /// writer barrier. The caller runs the ordinary strict FORGET checks.
    pub(super) fn apply_http_terminal_ack(
        &mut self,
        forget: &StreamForget,
        ack: HttpTerminalAck,
    ) -> Result<(), ClientError> {
        // Independently reconcile the owner's request-direction proof
        // before changing the response cursor. Any local writer debt is
        // still subject to the original five-second proof window.
        self.validate_stream_forget_mode(forget, true, true)?;
        self.streams
            .get_mut(&forget.stream_id)
            .ok_or_else(|| ClientError::Protocol("missing HTTP stream".to_owned()))?
            .sequence
            .apply_ack(Direction::ConnectorToRelay, ack.sequence)
            .map_err(|error| ClientError::Protocol(error.to_string()))
    }
}
