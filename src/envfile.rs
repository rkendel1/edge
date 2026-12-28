//! `.env` files: read every variable, and change one without disturbing anything else
//! (comments, order, spacing, quoting of other lines and line endings are preserved).

/// Characters that need no quoting in Compose, systemd or a shell.
fn safe_bare(v: &str) -> bool {
    v.chars()
        .all(|c| c.is_ascii_alphanumeric() || "_./:@%+=,-".contains(c))
}

pub fn valid_key(k: &str) -> bool {
    let mut c = k.chars();
    k.len() <= 128
        && c.next()
            .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// (prefix up to and including '=', key, value text) of an assignment line.
fn assignment(line: &str) -> Option<(&str, &str, &str)> {
    let t = line.trim_start();
    let t2 = t.strip_prefix("export ").map_or(t, str::trim_start);
    let eq = t2.find('=')?;
    let key = &t2[..eq];
    if !valid_key(key) {
        return None;
    }
    let at = line.len() - t2.len() + eq + 1;
    Some((&line[..at], key, line[at..].trim_end_matches('\r')))
}

/// The value a consumer sees, or None for a quote that does not close on its line.
fn decode(raw: &str) -> Option<String> {
    let raw = raw.trim();
    match raw.chars().next() {
        Some('\'') => raw[1..].find('\'').map(|end| raw[1..=end].to_string()),
        Some('"') => {
            let mut out = String::new();
            let mut chars = raw[1..].chars();
            while let Some(c) = chars.next() {
                match c {
                    '"' => return Some(out),
                    '\\' => match chars.next()? {
                        e @ ('"' | '\\' | '$') => out.push(e),
                        e => out.extend(['\\', e]),
                    },
                    c => out.push(c),
                }
            }
            None
        }
        _ => Some(raw.to_string()),
    }
}

/// Write `value` so that it reads back exactly, keeping the line's quoting style if possible.
fn encode(value: &str, previous: &str) -> Result<String, String> {
    if value.contains(['\n', '\r', '\0']) {
        return Err("values must be a single line".into());
    }
    let double = !value.contains(['"', '\\', '$', '`']);
    let single = !value.contains('\'');
    Ok(match previous.trim().chars().next() {
        Some('"') if double => format!("\"{value}\""),
        Some('\'') if single => format!("'{value}'"),
        _ if safe_bare(value) => value.to_string(),
        _ if single => format!("'{value}'"),
        _ if double => format!("\"{value}\""),
        _ => {
            return Err(
                "a value containing a single quote together with \", \\, $ or ` cannot be written portably"
                    .into(),
            );
        }
    })
}

pub struct EnvFile {
    /// Lines including their '\n', so that joining them gives the original bytes.
    lines: Vec<String>,
}

impl EnvFile {
    pub fn parse(text: &str) -> EnvFile {
        EnvFile {
            lines: text.split_inclusive('\n').map(str::to_string).collect(),
        }
    }

    pub fn render(&self) -> String {
        self.lines.concat()
    }

    fn assignments(&self) -> impl Iterator<Item = (usize, &str, &str)> {
        self.lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| assignment(l.trim_end_matches('\n')).map(|(_, k, v)| (i, k, v)))
    }

    /// Variable names in file order, each once.
    pub fn keys(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (_, k, _) in self.assignments() {
            if !out.iter().any(|x| x == k) {
                out.push(k.to_string());
            }
        }
        out
    }

    /// The last assignment wins, as in Compose and the shell.
    pub fn get(&self, key: &str) -> Option<String> {
        let (_, _, raw) = self.assignments().filter(|a| a.1 == key).last()?;
        decode(raw)
    }

    /// Multi-line quoted values are not edited: rewriting one line would corrupt them.
    pub fn editable(&self) -> bool {
        self.assignments().all(|(_, _, v)| decode(v).is_some())
    }

    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        if !valid_key(key) {
            return Err(format!("{key:?} is not a variable name"));
        }
        if !self.editable() {
            return Err("this file has a multi-line value; edit it by hand".into());
        }
        let found = self
            .assignments()
            .filter(|a| a.1 == key)
            .last()
            .map(|(i, _, v)| (i, v.to_string()));
        match found {
            Some((i, raw)) => {
                if decode(&raw).as_deref() == Some(value) {
                    return Ok(());
                }
                let line = &self.lines[i];
                let body = line.trim_end_matches(['\n', '\r']);
                let ending = &line[body.len()..];
                let prefix = assignment(body).expect("an assignment").0;
                self.lines[i] = format!("{prefix}{}{ending}", encode(value, &raw)?);
            }
            None => {
                let new = format!("{key}={}\n", encode(value, "")?);
                if let Some(last) = self.lines.last_mut()
                    && !last.ends_with('\n')
                {
                    last.push('\n');
                }
                self.lines.push(new);
            }
        }
        Ok(())
    }

    /// Remove every assignment of `key`. Returns whether there was one.
    pub fn unset(&mut self, key: &str) -> Result<bool, String> {
        if !self.editable() {
            return Err("this file has a multi-line value; edit it by hand".into());
        }
        let before = self.lines.len();
        self.lines
            .retain(|l| assignment(l.trim_end_matches('\n')).is_none_or(|a| a.1 != key));
        Ok(before != self.lines.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# db\nexport DB_URL=\"postgres://u:p@h/db\"\r\n\nTOKEN='a#b $c'\nEMPTY=\nPLAIN=x\n  INDENT=1 \nnot a line\nLAST=z";

    #[test]
    fn untouched_bytes_survive_an_edit() {
        let mut f = EnvFile::parse(SAMPLE);
        assert_eq!(f.render(), SAMPLE);
        assert_eq!(
            f.keys(),
            ["DB_URL", "TOKEN", "EMPTY", "PLAIN", "INDENT", "LAST"]
        );
        assert_eq!(f.get("TOKEN").as_deref(), Some("a#b $c"));
        for k in f.keys() {
            let v = f.get(&k).unwrap();
            f.set(&k, &v).unwrap();
        }
        assert_eq!(
            f.render(),
            SAMPLE,
            "rewriting current values changes nothing"
        );
        f.set("DB_URL", "postgres://new").unwrap();
        f.set("NEW", "has space").unwrap();
        assert_eq!(
            f.render(),
            SAMPLE.replace("postgres://u:p@h/db", "postgres://new") + "\nNEW='has space'\n"
        );
        assert!(f.unset("PLAIN").unwrap());
        assert!(!f.render().contains("PLAIN"));
    }

    #[test]
    fn written_values_read_back_exactly() {
        for v in [
            "",
            "abc",
            "a b",
            "#x",
            "$HOME",
            "it's",
            "say \"hi\"",
            "a\\b",
            "==",
            "a;rm -rf /",
        ] {
            for start in ["K=old\n", "K=\"old\"\n", "K='old'\n", ""] {
                let mut f = EnvFile::parse(start);
                f.set("K", v).unwrap();
                assert_eq!(
                    f.get("K").as_deref(),
                    Some(v),
                    "{start:?} {v:?} -> {:?}",
                    f.render()
                );
            }
        }
        assert!(EnvFile::parse("").set("K", "a\nb").is_err());
        assert!(EnvFile::parse("").set("K", "it's $x").is_err());
        assert!(EnvFile::parse("").set("bad key", "v").is_err());
    }

    #[test]
    fn multi_line_values_are_read_only() {
        let mut f = EnvFile::parse("KEY=\"-----BEGIN\nabc\n-----END\"\n");
        assert!(!f.editable());
        assert!(f.set("OTHER", "1").is_err());
        assert!(f.unset("KEY").is_err());
    }
}
