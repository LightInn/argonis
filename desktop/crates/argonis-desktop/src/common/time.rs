//! Dates RFC 3339 renvoyées par le serveur, affichées en relatif ("il y a 5 min").

use std::time::{Duration, SystemTime, UNIX_EPOCH};

const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Lit "2026-12-15T05:47:21Z", "2026-12-15T05:47:21.123+01:00", etc.
pub fn parse(s: &str) -> Option<SystemTime> {
    let s = s.trim();
    if s.len() < 20 {
        return None;
    }
    let field = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (year, month, day, hour, minute, second) =
        (field(0..4)?, field(5..7)?, field(8..10)?, field(11..13)?, field(14..16)?, field(17..19)?);
    let mut rest = s.get(19..)?;
    if let Some(r) = rest.strip_prefix('.') {
        rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let offset = match rest {
        "Z" | "z" => 0,
        r if r.len() == 6 && (r.starts_with('+') || r.starts_with('-')) => {
            let sign = if r.starts_with('-') { -1 } else { 1 };
            sign * (r.get(1..3)?.parse::<i64>().ok()? * 3600 + r.get(4..6)?.parse::<i64>().ok()? * 60)
        }
        _ => return None,
    };
    let secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset;
    Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).ok()?))
}

/// Les secondes depuis 1970 d'une date RFC 3339
pub fn secs(s: &str) -> Option<i64> {
    let t = parse(s)?;
    i64::try_from(t.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()
}

/// L'heure présente, en secondes depuis 1970
pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_secs()).ok()).unwrap_or(0)
}

/// L'heure locale, de 0 à 23
#[cfg(unix)]
#[expect(unsafe_code, reason = "la libc est la seule source du fuseau local sans dépendance de plus")]
pub fn local_hour() -> u32 {
    // SAFETY: `time` accepte un pointeur nul et ne fait que lire l'horloge.
    let t = unsafe { libc::time(std::ptr::null_mut()) };
    // SAFETY: `tm` n'a que des champs entiers et pointeurs, valides une fois mis à zéro.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `localtime_r` remplit la structure fournie et ne garde aucun pointeur.
    if unsafe { libc::localtime_r(&raw const t, &raw mut tm) }.is_null() {
        return utc_hour();
    }
    u32::try_from(tm.tm_hour).unwrap_or(0)
}

/// L'heure locale, de 0 à 23
#[cfg(windows)]
#[expect(unsafe_code, reason = "GetLocalTime est la seule source du fuseau local sans dépendance de plus")]
pub fn local_hour() -> u32 {
    // SAFETY: `GetLocalTime` remplit la structure fournie.
    let st = unsafe {
        let mut st: windows_sys::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st);
        st
    };
    u32::from(st.wHour)
}

#[cfg(not(any(unix, windows)))]
pub fn local_hour() -> u32 {
    utc_hour()
}

#[cfg(not(windows))]
fn utc_hour() -> u32 {
    u32::try_from(now_secs().rem_euclid(86_400) / 3600).unwrap_or(0)
}

/// "à l'instant", "il y a 5 min", "il y a 3 h", "il y a 2 j".
pub fn ago(s: &str) -> String {
    let Some(t) = parse(s) else {
        return if s.is_empty() { "jamais".into() } else { s.into() };
    };
    let secs = SystemTime::now().duration_since(t).map_or(0, |d| d.as_secs());
    if secs < 60 { "à l'instant".into() } else { format!("il y a {}", span(secs)) }
}

/// La durée écoulée depuis `s`, pour « depuis … » : « 3 j », « 2 h », « 5 min »
pub fn since(s: &str) -> String {
    parse(s).map_or_else(|| s.into(), |t| span(SystemTime::now().duration_since(t).map_or(0, |d| d.as_secs())))
}

/// « 3 j », « 2 h », « 5 min », « moins d'une minute »
fn span(secs: u64) -> String {
    match secs {
        0..60 => "moins d'une minute".into(),
        60..3600 => format!("{} min", secs / 60),
        3600..86_400 => format!("{} h", secs / 3600),
        _ => format!("{} j", secs / 86_400),
    }
}

/// Date courte "15/12/2026", en UTC.
pub fn date(s: &str) -> String {
    match (s.get(0..4), s.get(5..7), s.get(8..10)) {
        (Some(y), Some(m), Some(d)) if parse(s).is_some() => format!("{d}/{m}/{y}"),
        _ => s.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        assert_eq!(parse("1970-01-01T00:00:00Z"), Some(UNIX_EPOCH));
        assert_eq!(parse("2026-12-15T05:47:21Z"), Some(UNIX_EPOCH + Duration::from_secs(1_797_313_641)));
        assert_eq!(parse("2026-12-15T06:47:21.5+01:00"), parse("2026-12-15T05:47:21Z"));
        assert_eq!(parse("pas une date"), None);
        assert_eq!(date("2026-12-15T05:47:21Z"), "15/12/2026");
        assert_eq!(ago(""), "jamais");
        assert_eq!(span(3 * 86_400 + 5), "3 j");
        assert_eq!(span(7200), "2 h");
        assert_eq!(span(30), "moins d'une minute");
    }
}
