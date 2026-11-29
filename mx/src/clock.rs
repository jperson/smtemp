//! The wall clock, as the Unix seconds that spool records, retry
//! schedules, debris sweeps and DKIM expiry checks compare against.

/// Returns the current time in seconds since the Unix epoch (0 if the
/// clock is before the epoch).
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
