pub(super) fn validate_rotation(
    interval: u64,
    handshake: u64,
    overlap: u64,
) -> Result<(), &'static str> {
    bounded(
        interval,
        86_400,
        "rotation.interval_seconds must be between 1 and 86400",
    )?;
    bounded(
        handshake,
        300,
        "rotation.handshake_timeout_seconds must be between 1 and 300",
    )?;
    bounded(
        overlap,
        3_600,
        "rotation.overlap_seconds must be between 1 and 3600",
    )?;
    if handshake >= overlap {
        return Err(
            "rotation.handshake_timeout_seconds must be less than rotation.overlap_seconds",
        );
    }
    if overlap >= interval {
        return Err("rotation.overlap_seconds must be less than rotation.interval_seconds");
    }
    Ok(())
}

fn bounded(value: u64, maximum: u64, message: &'static str) -> Result<(), &'static str> {
    if value == 0 || value > maximum {
        Err(message)
    } else {
        Ok(())
    }
}
