//! `Instant` and `SystemTime` backed by a host-injected clock installed via [`set_clock`].

pub use std::time::*;

use std::sync::OnceLock;

static CLOCK: OnceLock<fn() -> f64> = OnceLock::new();

/// Installs the source of milliseconds since the Unix epoch (for example `Date.now()` in the
/// browser). Only the first call takes effect; until installed, every reading is `0.0` ms.
pub fn set_clock(now_ms: fn() -> f64) {
    let _ = CLOCK.set(now_ms);
}

fn now() -> Duration {
    let ms = CLOCK.get().map_or(0.0, |clock| clock());
    if !ms.is_finite() || ms < 0.0 {
        return Duration::ZERO;
    }
    Duration::try_from_secs_f64(ms / 1000.0).unwrap_or_default()
}

/// Start of the Unix epoch (`1970-01-01T00:00:00Z`).
pub const UNIX_EPOCH: SystemTime = SystemTime(Duration::ZERO);

/// Elapsed-time measurement; saturates at zero if the host clock moves backwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(Duration);

impl Instant {
    /// Returns an `Instant` corresponding to the current host clock reading.
    #[must_use]
    pub fn now() -> Self {
        Self(now())
    }

    /// Returns the amount of time elapsed since this `Instant`, saturating at zero if the clock
    /// stepped backwards.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        now().saturating_sub(self.0)
    }

    /// Returns the amount of time elapsed from `earlier` to `self`, saturating at zero.
    #[must_use]
    pub fn duration_since(&self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

/// Wall-clock timestamp backed by the host clock installed via [`set_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemTime(Duration);

impl SystemTime {
    /// Anchor in time corresponding to `1970-01-01T00:00:00Z`.
    pub const UNIX_EPOCH: Self = UNIX_EPOCH;

    /// Returns the current wall-clock time from the installed host clock.
    #[must_use]
    pub fn now() -> Self {
        Self(now())
    }

    /// Returns the elapsed duration from `earlier` to `self`.
    ///
    /// # Errors
    /// Returns [`ClockWentBackwards`] if `earlier` is later than `self`.
    pub fn duration_since(&self, earlier: Self) -> Result<Duration, ClockWentBackwards> {
        self.0.checked_sub(earlier.0).ok_or(ClockWentBackwards)
    }
}

/// Stand-in for `std::time::SystemTimeError`, which cannot be constructed outside `std`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockWentBackwards;

impl std::fmt::Display for ClockWentBackwards {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("second time provided was later than self")
    }
}

impl std::error::Error for ClockWentBackwards {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_CLOCK_BITS: AtomicU64 = AtomicU64::new(0);

    fn test_clock_ms() -> f64 {
        f64::from_bits(TEST_CLOCK_BITS.load(Ordering::SeqCst))
    }

    fn set_test_time_ms(ms: f64) {
        TEST_CLOCK_BITS.store(ms.to_bits(), Ordering::SeqCst);
    }

    #[test]
    fn clock_is_deterministic_and_handles_forward_and_backward_steps() {
        // Before any clock is installed, readings are deterministically 0.
        assert_eq!(Instant::now().duration_since(Instant::now()), Duration::ZERO);
        assert_eq!(
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap(),
            Duration::ZERO
        );

        set_clock(test_clock_ms);

        // Subsequent set_clock calls are ignored (OnceLock semantics).
        fn other_clock() -> f64 {
            999_999.0
        }
        set_clock(other_clock);

        set_test_time_ms(1_500.0);
        let t0 = Instant::now();
        let st0 = SystemTime::now();
        assert_eq!(
            st0.duration_since(UNIX_EPOCH).unwrap(),
            Duration::from_millis(1_500)
        );

        // Repeated reads at the same tick are identical.
        assert_eq!(Instant::now(), t0);
        assert_eq!(t0.elapsed(), Duration::ZERO);

        // Advance forward by 2.75 s.
        set_test_time_ms(4_250.0);
        let t1 = Instant::now();
        let st1 = SystemTime::now();
        assert_eq!(t0.elapsed(), Duration::from_millis(2_750));
        assert_eq!(t1.duration_since(t0), Duration::from_millis(2_750));
        assert_eq!(
            st1.duration_since(st0).unwrap(),
            Duration::from_millis(2_750)
        );

        // Backward step: Instant saturates to 0, SystemTime returns ClockWentBackwards.
        set_test_time_ms(1_000.0);
        assert_eq!(t1.elapsed(), Duration::ZERO);
        assert_eq!(t0.duration_since(t1), Duration::ZERO);
        let st_back = SystemTime::now();
        assert_eq!(st_back.duration_since(st1), Err(ClockWentBackwards));

        // Negative or non-finite host clock values clamp cleanly to 0 without panicking.
        set_test_time_ms(-50.0);
        assert_eq!(
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap(),
            Duration::ZERO
        );
        set_test_time_ms(f64::NAN);
        assert_eq!(
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap(),
            Duration::ZERO
        );
    }
}
