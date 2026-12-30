//! Local limits of a blind relay (11 §7).
//!
//! A node in relay mode 2 and the relay-only service forward end-to-end
//! encrypted Noise streams between other peers. They never read or store
//! the forwarded bytes. These limits bound what one relay spends on them.
//! They are local settings with no wire format or consensus effect.

use std::io;

/// The limits a blind relay applies to the sessions it forwards.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayLimits {
    /// Relayed sessions (paired streams) open at once.
    pub max_sessions: u32,
    /// Sessions, including pairings still waiting for their other side,
    /// one client key may hold at once.
    pub max_sessions_per_client: u32,
    /// Forwarded bytes per second in each session.
    pub session_bytes_per_second: u32,
    /// Forwarded bytes per second over all sessions together.
    pub total_bytes_per_second: u32,
    /// A session without traffic for this long is closed.
    pub idle_timeout_ms: u32,
}

impl Default for RelayLimits {
    /// Limits for a small public server: about 64 Mbit/s in total.
    fn default() -> Self {
        Self {
            max_sessions: 256,
            max_sessions_per_client: 16,
            session_bytes_per_second: 2 * 1024 * 1024,
            total_bytes_per_second: 8 * 1024 * 1024,
            idle_timeout_ms: 120_000,
        }
    }
}

/// The idle timeout's lower bound: a shorter one closes live sessions
/// between their keepalives.
pub const MIN_IDLE_TIMEOUT_MS: u32 = 10_000;
/// Relay keys one SetRelay list carries (11 §4).
pub const MAX_RELAYS: usize = 128;
/// The sidecar launch variable that carries the limits.
pub const LIMITS_ENVIRONMENT: &str = "NACRE_SIDECAR_RELAY_LIMITS";

impl RelayLimits {
    /// Every limit is positive, a client fits within the total and the
    /// idle timeout outlasts keepalives.
    pub fn check(&self) -> io::Result<()> {
        let valid = self.max_sessions > 0
            && (1..=self.max_sessions).contains(&self.max_sessions_per_client)
            && (1..=self.total_bytes_per_second).contains(&self.session_bytes_per_second)
            && self.idle_timeout_ms >= MIN_IDLE_TIMEOUT_MS;
        if valid {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid blind relay limits",
            ))
        }
    }

    /// The launch value: the five limits in field order, comma separated.
    pub fn environment(&self) -> String {
        format!(
            "{},{},{},{},{}",
            self.max_sessions,
            self.max_sessions_per_client,
            self.session_bytes_per_second,
            self.total_bytes_per_second,
            self.idle_timeout_ms
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_checked_and_encoded_in_field_order() {
        let limits = RelayLimits::default();
        assert!(limits.check().is_ok());
        assert_eq!(limits.environment(), "256,16,2097152,8388608,120000");
        for invalid in [
            RelayLimits {
                max_sessions: 0,
                ..limits
            },
            RelayLimits {
                max_sessions_per_client: 0,
                ..limits
            },
            RelayLimits {
                max_sessions_per_client: 257,
                ..limits
            },
            RelayLimits {
                session_bytes_per_second: 0,
                ..limits
            },
            RelayLimits {
                session_bytes_per_second: limits.total_bytes_per_second + 1,
                ..limits
            },
            RelayLimits {
                idle_timeout_ms: MIN_IDLE_TIMEOUT_MS - 1,
                ..limits
            },
        ] {
            assert_eq!(
                invalid.check().unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{invalid:?}"
            );
        }
    }
}
