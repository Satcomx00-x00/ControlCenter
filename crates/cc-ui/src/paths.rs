//! Path helpers for the file browser, in the remote machine's syntax
//! (`/` or `\`). Plain Rust, so they are unit-tested on any target.

pub fn join(dir: &str, name: &str, sep: char) -> String {
    if dir.ends_with(sep) {
        format!("{dir}{name}")
    } else {
        format!("{dir}{sep}{name}")
    }
}

/// Parent directory, or `None` at a root ("/" or "C:\").
pub fn parent(path: &str, sep: char) -> Option<String> {
    let t = path.trim_end_matches(sep);
    let i = t.rfind(sep)?;
    let head = &t[..i];
    Some(if head.is_empty() || head.ends_with(':') {
        format!("{head}{sep}")
    } else {
        head.to_string()
    })
}

pub fn crumbs(path: &str, sep: char) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut p = Some(path.to_string());
    while let Some(cur) = p {
        let label = cur
            .trim_end_matches(sep)
            .rsplit(sep)
            .next()
            .filter(|s| !s.is_empty() && !s.ends_with(':'))
            .map(str::to_string)
            .unwrap_or_else(|| cur.clone());
        p = parent(&cur, sep);
        out.push((label, cur));
    }
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parents() {
        assert_eq!(parent("/", '/'), None);
        assert_eq!(parent("/home", '/'), Some("/".into()));
        assert_eq!(parent("/home/a/", '/'), Some("/home".into()));
        assert_eq!(parent("C:\\", '\\'), None);
        assert_eq!(parent("C:\\Users", '\\'), Some("C:\\".into()));
        assert_eq!(join("C:\\", "x", '\\'), "C:\\x");
        assert_eq!(crumbs("/home/a", '/').len(), 3);
    }
}
