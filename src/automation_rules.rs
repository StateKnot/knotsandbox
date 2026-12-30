//! UTC and explicit local recurrence and bounded missed-run decisions. The caller supplies
//! PostgreSQL clock time; this module neither sleeps nor starts any operation.
//! Grammar and iterator: https://docs.rs/cron/0.17.0/cron/struct.Schedule.html
use super::contract;
use chrono::{DateTime, Duration, TimeZone, Utc};
use chrono_tz::Tz;
use cron::Schedule;
use std::str::FromStr;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuleError {
    #[error("invalid time zone or seven-field cron")]
    InvalidCron,
    #[error("automation time or grace limit is invalid")]
    InvalidTime,
    #[error("no occurrence exists within the explicit delegation lifetime")]
    NoOccurrence,
}

pub struct UtcCron {
    canonical: String,
    schedule: Schedule,
    zone: Tz,
}
impl UtcCron {
    /// Seven fields: sec/min/hour/day-of-month/month/day-of-week/year.
    /// Seconds must be 0, years *, days use cron 0.17's documented AND
    /// semantics. No timezone input, local host timezone or DST conversion.
    pub fn parse(expression: &str) -> Result<Self, RuleError> {
        if expression.len() > contract::CRON_EXPRESSION_BYTES_MAX || !expression.is_ascii() {
            return Err(RuleError::InvalidCron);
        }
        let fields: Vec<_> = expression.split_ascii_whitespace().collect();
        if fields.len() != contract::CRON_FIELD_COUNT
            || fields[0] != contract::CRON_SECONDS_FIELD
            || fields[contract::CRON_FIELD_COUNT - 1] != contract::CRON_YEAR_FIELD
        {
            return Err(RuleError::InvalidCron);
        }
        let canonical = fields.join(" ");
        let schedule = Schedule::from_str(&canonical).map_err(|_| RuleError::InvalidCron)?;
        Ok(Self {
            canonical,
            schedule,
            zone: chrono_tz::UTC,
        })
    }
    pub fn in_zone(expression: &str, name: &str) -> Result<Self, RuleError> {
        if name.len() > 64 || (name != "UTC" && !name.contains('/')) {
            return Err(RuleError::InvalidCron);
        }
        let zone: Tz = name.parse().map_err(|_| RuleError::InvalidCron)?;
        let mut rule = Self::parse(expression)?;
        rule.zone = zone;
        rule.canonical = format!("TZ={zone} {}", rule.canonical);
        Ok(rule)
    }
    pub(super) fn stored(kind: &str, value: &str) -> Result<Self, RuleError> {
        match kind {
            "CRON_UTC" => Self::parse(value),
            "CRON_LOCAL" => {
                let (zone, expr) = value
                    .strip_prefix("TZ=")
                    .and_then(|s| s.split_once(' '))
                    .ok_or(RuleError::InvalidCron)?;
                Self::in_zone(expr, zone)
            }
            _ => Err(RuleError::InvalidCron),
        }
    }
    pub fn expression(&self) -> &str {
        &self.canonical
    }
    pub fn next_after(
        &self,
        after: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, RuleError> {
        // Enumerate wall-clock candidates with no timezone transitions in
        // the iterator. Gaps have no instant; folds use the earlier instant
        // only, even after a restart during the second copy of the hour.
        let wall = after.with_timezone(&self.zone).naive_local().and_utc();
        let limit = expires_at
            .checked_add_signed(Duration::days(1))
            .ok_or(RuleError::InvalidTime)?;
        for candidate in self.schedule.after(&wall).take_while(|c| *c < limit) {
            let Some(instant) = self
                .zone
                .from_local_datetime(&candidate.naive_utc())
                .earliest()
            else {
                continue;
            };
            let due = instant.with_timezone(&Utc);
            if due >= expires_at {
                break;
            }
            if due > after {
                return Ok(due);
            }
        }
        Err(RuleError::NoOccurrence)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DueDecision {
    NotDue,
    Ready {
        scheduled_for: DateTime<Utc>,
        deadline: DateTime<Utc>,
        next_due: Option<DateTime<Utc>>,
    },
    Skipped {
        from: DateTime<Utc>,
        through: DateTime<Utc>,
        next_due: Option<DateTime<Utc>>,
    },
    Expired,
}
/// A missed interval is one historical skipped span. It never starts a catch-up
/// loop or manufactures one execution per minute during an outage.
pub fn decide_due(
    cron: Option<&UtcCron>,
    due: DateTime<Utc>,
    now: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    grace_seconds: u32,
) -> Result<DueDecision, RuleError> {
    if !(contract::GRACE_MIN..=contract::GRACE_MAX).contains(&grace_seconds) {
        return Err(RuleError::InvalidTime);
    }
    if now >= expires_at || due >= expires_at {
        return Ok(DueDecision::Expired);
    }
    if now < due {
        return Ok(DueDecision::NotDue);
    }
    let deadline = due
        .checked_add_signed(Duration::seconds(grace_seconds as i64))
        .ok_or(RuleError::InvalidTime)?
        .min(expires_at);
    let next_due = cron.and_then(|c| c.next_after(now, expires_at).ok());
    if now >= deadline {
        Ok(DueDecision::Skipped {
            from: due,
            through: now,
            next_due,
        })
    } else {
        Ok(DueDecision::Ready {
            scheduled_for: due,
            deadline,
            next_due,
        })
    }
}
