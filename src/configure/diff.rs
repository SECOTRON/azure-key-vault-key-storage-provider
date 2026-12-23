//! Line diff of two small texts (config.json), for showing a change before writing it.

/// `-` / `+` / ` ` prefixed lines (longest common subsequence); empty if equal.
pub fn lines(old: &str, new: &str) -> String {
    if old == new {
        return String::new();
    }
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // lcs[i][j]: common lines of a[i..] and b[j..].
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, String::new());
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            out += &format!("  {}\n", a[i]);
            i += 1;
            j += 1;
        } else if i < a.len() && (j == b.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            out += &format!("- {}\n", a[i]);
            i += 1;
        } else {
            out += &format!("+ {}\n", b[j]);
            j += 1;
        }
    }
    out
}

/// Hides the value of lines that carry a credential-like setting (the Application Insights
/// connection string holds an ingestion key), for output that may land in logs.
pub fn redact(diff: &str) -> String {
    diff.lines()
        .map(|l| match l.find("\"app_insights_connection_string\":") {
            Some(i) => {
                let rest = &l[i..];
                let comma = if rest.trim_end().ends_with(',') {
                    ","
                } else {
                    ""
                };
                format!(
                    "{}\"app_insights_connection_string\": \"<hidden>\"{comma}",
                    &l[..i]
                )
            }
            None => l.to_string(),
        })
        .map(|l| l + "\n")
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_removed_and_added_lines() {
        assert_eq!(lines("a\nb\n", "a\nb\n"), "");
        assert_eq!(lines("a\nb\nc", "a\nx\nc"), "  a\n- b\n+ x\n  c\n");
        assert_eq!(lines("", "a"), "+ a\n");
        assert_eq!(lines("a", ""), "- a\n");
    }

    #[test]
    fn hides_the_connection_string() {
        let d = "+     \"app_insights_connection_string\": \"InstrumentationKey=abc\",\n  x\n";
        assert_eq!(
            redact(d),
            "+     \"app_insights_connection_string\": \"<hidden>\",\n  x\n"
        );
    }
}
