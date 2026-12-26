//! Bounded configuration values.

use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};

/// Rotation policy. All durations are whole seconds.
///
/// `overlap_seconds` bounds coexistence from opening a replacement data socket,
/// including its handshake. An abort before commit closes the replacement;
/// after commit the old socket must close within this budget. It is not an
/// additional drain period after the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RotationConfig {
    /// Target age of a data socket before replacement; 1..=86,400 seconds.
    pub interval_seconds: u64,
    /// Replacement handshake deadline; 1..=300 seconds, less than overlap.
    pub handshake_timeout_seconds: u64,
    /// Total replacement overlap; 1..=3,600 seconds, less than the interval.
    pub overlap_seconds: u64,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            interval_seconds: 300,
            handshake_timeout_seconds: 10,
            overlap_seconds: 30,
        }
    }
}

impl RotationConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        bounded(
            self.interval_seconds,
            86_400,
            "rotation.interval_seconds must be between 1 and 86400",
        )?;
        bounded(
            self.handshake_timeout_seconds,
            300,
            "rotation.handshake_timeout_seconds must be between 1 and 300",
        )?;
        bounded(
            self.overlap_seconds,
            3_600,
            "rotation.overlap_seconds must be between 1 and 3600",
        )?;
        if self.handshake_timeout_seconds >= self.overlap_seconds {
            return Err(ConfigError::Invalid(
                "rotation.handshake_timeout_seconds must be less than rotation.overlap_seconds",
            ));
        }
        if self.overlap_seconds >= self.interval_seconds {
            return Err(ConfigError::Invalid(
                "rotation.overlap_seconds must be less than rotation.interval_seconds",
            ));
        }
        Ok(())
    }
}

fn bounded(value: u64, maximum: u64, message: &'static str) -> Result<(), ConfigError> {
    if value == 0 || value > maximum {
        Err(ConfigError::Invalid(message))
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    Invalid(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

impl Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Result<RotationConfig, String> {
        let config: RotationConfig = toml::from_str(input).map_err(|error| error.to_string())?;
        config.validate().map_err(|error| error.to_string())?;
        Ok(config)
    }

    #[test]
    fn empty_configuration_uses_five_minute_rotation() {
        let rotation = parse("").unwrap();
        assert_eq!(rotation.interval_seconds, 300);
        assert_eq!(rotation.handshake_timeout_seconds, 10);
        assert_eq!(rotation.overlap_seconds, 30);
    }

    #[test]
    fn supports_partial_rotation_overrides() {
        let rotation = parse("interval_seconds = 600").unwrap();
        assert_eq!(rotation.interval_seconds, 600);
        assert_eq!(rotation.handshake_timeout_seconds, 10);
        assert_eq!(rotation.overlap_seconds, 30);
    }

    #[test]
    fn rejects_invalid_timing_and_overflow_inputs() {
        for input in [
            "interval_seconds = 0",
            "interval_seconds = -1",
            "interval_seconds = 86401",
            "interval_seconds = 9223372036854775807",
            "interval_seconds = 18446744073709551616",
            "interval_seconds = 1.5",
            "handshake_timeout_seconds = 0",
            "handshake_timeout_seconds = 301",
            "overlap_seconds = 0",
            "overlap_seconds = 3601",
            "handshake_timeout_seconds = 30",
            "handshake_timeout_seconds = 31",
            "interval_seconds = 30",
            "interval_seconds = 29",
        ] {
            assert!(parse(input).is_err(), "accepted {input}");
        }
    }

    #[test]
    fn accepts_valid_boundary_timings() {
        for input in [
            "interval_seconds = 3\nhandshake_timeout_seconds = 1\noverlap_seconds = 2",
            "interval_seconds = 86400\nhandshake_timeout_seconds = 300\noverlap_seconds = 3600",
        ] {
            parse(input).unwrap();
        }
    }

    #[test]
    fn refuses_an_unknown_key() {
        assert!(parse("interval_second = 300").is_err());
    }
}
