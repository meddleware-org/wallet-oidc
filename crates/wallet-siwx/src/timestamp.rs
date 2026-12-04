//! The challenge's timestamps in its stored JSON, and in the signed text.
//!
//! In JSON: RFC 3339 in UTC with `Z` and as many fractional digits as needed (none, 3, 6 or 9, the form the earlier chrono-based code in
//! Link in Bio wrote, so records stored by it read back and are written back identically). Any RFC 3339 offset is read and normalised to UTC.
//! In the signed text: whole seconds, UTC, `Z` ([`text`]).

use serde::{Deserialize, Deserializer, Serializer};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

/// The first part of every timestamp: date and whole seconds.
const SECONDS: &[time::format_description::BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]");

/// An instant as `YYYY-MM-DDTHH:MM:SSZ` in UTC, the form the signed text uses (the fraction is dropped; expiry checks use the full instant).
///
/// Returns an empty string only if the year cannot be written in four digits, which `Challenge::validate` refuses before any text is built.
pub fn text(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    t.format(SECONDS).map(|s| format!("{s}Z")).unwrap_or_default()
}

/// An instant as RFC 3339 in UTC, with no fraction, three, six or nine digits, whichever is the shortest that is exact.
pub fn format(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    let secs = t.format(SECONDS).unwrap_or_default();
    // The shortest of the forms the earlier code wrote that is still exact.
    let fraction = match t.nanosecond() {
        0 => String::new(),
        n if n % 1_000_000 == 0 => format!(".{:03}", n / 1_000_000),
        n if n % 1_000 == 0 => format!(".{:06}", n / 1_000),
        n => format!(".{n:09}"),
    };
    format!("{secs}{fraction}Z")
}

/// Write a timestamp as its string form (for `#[serde(with = "...")]`).
pub fn serialize<S: Serializer>(t: &OffsetDateTime, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format(*t))
}

/// Read an RFC 3339 timestamp with any offset, normalised to UTC (for `#[serde(with = "...")]`).
pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<OffsetDateTime, D::Error> {
    let s = String::deserialize(d)?;
    OffsetDateTime::parse(&s, &Rfc3339).map(|t| t.to_offset(UtcOffset::UTC)).map_err(serde::de::Error::custom)
}
