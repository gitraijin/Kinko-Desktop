//! Text that came from an app or a relay, made fit for a terminal or a window.

/// Without control and direction characters, which could hide or fake what is
/// shown. Line breaks stay if `lines`.
pub fn clean(text: &str, max: usize, lines: bool) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if (c == '\n' && !lines) || c == '\t' { ' ' } else { c })
        .filter(|&c| c == '\n' || !(c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{061c}')))
        .take(max + 1)
        .collect();
    if out.chars().count() > max {
        out = out.chars().take(max).collect::<String>() + "…";
    }
    out
}

pub fn line(text: &str, max: usize) -> String {
    clean(text, max, false).trim().to_string()
}

/// "15m", "1h", "7d" in milliseconds.
pub fn duration(text: &str) -> Option<i64> {
    let text = text.trim();
    let unit = match text.chars().last()? {
        'm' => 60_000,
        'h' => 3_600_000,
        'd' => 86_400_000,
        _ => return None,
    };
    let n: i64 = text[..text.len() - 1].parse().ok()?;
    if n > 0 { n.checked_mul(unit) } else { None }
}

#[cfg(test)]
mod tests {
    #[test]
    fn nothing_hidden() {
        assert_eq!(super::line("a\x1b[2Jb\u{202e}c\nd", 99), "a[2Jbc d");
        assert_eq!(super::clean("abcdef", 3, true), "abc…");
        assert_eq!(super::clean("abc", 3, true), "abc");
    }

    #[test]
    fn durations() {
        assert_eq!(super::duration("15m"), Some(900_000));
        assert_eq!(super::duration("7d"), Some(604_800_000));
        for bad in ["", "h", "-1h", "0m", "5", "5y", "é", "99999999999999999d"] {
            assert_eq!(super::duration(bad), None, "{bad}");
        }
    }
}
