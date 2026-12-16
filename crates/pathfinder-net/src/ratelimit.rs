//! Async token-bucket rate limiter and RFC 7231 `Retry-After` parser.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::Mutex;

/// Token-bucket pacing configuration for rate-limited public endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Sustained refill rate in requests per second (must be >= 1).
    pub requests_per_second: u32,
    /// Maximum burst tokens available immediately (must be >= 1).
    pub burst: u32,
}

impl RateLimitConfig {
    /// Conservative default for public third-party Esplora instances (5 req/s, burst 10).
    #[must_use]
    pub const fn public_esplora_default() -> Self {
        Self {
            requests_per_second: 5,
            burst: 10,
        }
    }
}

/// Fair FIFO GCRA token-bucket pacer: each caller reserves its exact departure
/// timestamp under the mutex and sleeps once, preventing thundering-herd races.
#[derive(Debug)]
pub(crate) struct TokenBucket {
    origin: Instant,
    interval_nanos: u64,
    burst_window_nanos: u64,
    // Theoretical Arrival Time offset by `burst_window_nanos` so `t = 0` never underflows.
    tat_nanos: Mutex<u64>,
}

impl TokenBucket {
    pub(crate) fn new(config: RateLimitConfig) -> Self {
        let rps = u64::from(config.requests_per_second.max(1));
        let burst = u64::from(config.burst.max(1));
        let interval_nanos = (1_000_000_000u64 / rps).max(1);
        let burst_window_nanos = interval_nanos.saturating_mul(burst);
        Self {
            origin: Instant::now(),
            interval_nanos,
            burst_window_nanos,
            tat_nanos: Mutex::new(0),
        }
    }

    pub(crate) async fn acquire(&self) {
        let sleep_nanos = {
            let mut tat = self.tat_nanos.lock().await;
            let elapsed = u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let now_offset = elapsed.saturating_add(self.burst_window_nanos);
            let slot = (*tat).max(elapsed);
            let scheduled = slot.saturating_add(self.interval_nanos);
            *tat = scheduled;
            scheduled.saturating_sub(now_offset)
        };

        if sleep_nanos > 0 {
            tokio::time::sleep(Duration::from_nanos(sleep_nanos)).await;
        }
    }
}

/// Parse an HTTP `Retry-After` header (delta-seconds or IMF-fixdate) into milliseconds.
#[must_use]
pub fn parse_retry_after_ms(header_val: &str) -> Option<u64> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    parse_retry_after_ms_at(header_val, now_secs)
}

/// Deterministic `Retry-After` parser parameterized by current UNIX epoch seconds.
#[must_use]
pub fn parse_retry_after_ms_at(header_val: &str, now_unix_secs: u64) -> Option<u64> {
    let trimmed = header_val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs.saturating_mul(1_000));
    }
    let target_secs = parse_imf_fixdate_unix_secs(trimmed)?;
    Some(
        target_secs
            .saturating_sub(now_unix_secs)
            .saturating_mul(1_000),
    )
}

/// Parse RFC 7231 IMF-fixdate (for example `"Wed, 21 Oct 2015 07:28:00 GMT"`) into UNIX seconds.
fn parse_imf_fixdate_unix_secs(s: &str) -> Option<u64> {
    let (_, rest) = s.split_once(',')?;
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 5 || !parts[4].eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day: u32 = parts[0].parse().ok()?;
    let month: u32 = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let mut hms = parts[3].split(':');
    let hour: u64 = hms.next()?.parse().ok()?;
    let min: u64 = hms.next()?.parse().ok()?;
    let sec: u64 = hms.next()?.parse().ok()?;
    if hms.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let day_secs = u64::try_from(days).ok()?.checked_mul(86_400)?;
    day_secs
        .checked_add(hour * 3_600)?
        .checked_add(min * 60)?
        .checked_add(sec)
}

/// Howard Hinnant's civil-from-epoch algorithm returning days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_delta_seconds_and_http_date() {
        assert_eq!(parse_retry_after_ms_at("12", 1_000), Some(12_000));
        assert_eq!(parse_retry_after_ms_at(" 0 ", 1_000), Some(0));
        // Wed, 21 Oct 2015 07:28:00 GMT == 1445412480
        assert_eq!(
            parse_retry_after_ms_at("Wed, 21 Oct 2015 07:28:00 GMT", 1_445_412_400),
            Some(80_000)
        );
        assert_eq!(
            parse_retry_after_ms_at("Wed, 21 Oct 2015 07:28:00 GMT", 1_445_412_500),
            Some(0)
        );
        assert_eq!(parse_retry_after_ms_at("garbage", 1_000), None);
    }
}
