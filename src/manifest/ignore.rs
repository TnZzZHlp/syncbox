use std::{fs, io::Read as _, path::Path};

use anyhow::{Result, ensure};

use super::LocalRoot;

pub const NAME: &str = ".syncboxignore";
const LIMIT: u64 = 64 * 1024;

pub fn ephemeral(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    (name.starts_with(".~lock.") && name.ends_with('#'))
        || (name.starts_with("~$")
            && name.rsplit_once('.').is_some_and(|(_, ext)| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "doc"
                        | "docx"
                        | "docm"
                        | "dot"
                        | "dotx"
                        | "dotm"
                        | "xls"
                        | "xlsx"
                        | "xlsm"
                        | "xlsb"
                        | "xlt"
                        | "xltx"
                        | "xltm"
                        | "ppt"
                        | "pptx"
                        | "pptm"
                        | "pot"
                        | "potx"
                        | "potm"
                        | "pps"
                        | "ppsx"
                        | "vsd"
                        | "vsdx"
                        | "pub"
                        | "accdb"
                        | "mdb"
                        | "rtf"
                        | "odt"
                        | "ods"
                        | "odp"
                )
            }))
}

#[derive(Default)]
pub(super) struct Rules(Vec<Rule>);

struct Rule {
    negate: bool,
    directory: bool,
    rooted: bool,
    parts: Vec<Vec<char>>,
}

impl Rules {
    pub(super) fn load(root: &Path, source: &LocalRoot) -> Result<Self> {
        match fs::symlink_metadata(root.join(NAME)) {
            Ok(meta) if !meta.is_file() => return Ok(Self::default()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let mut bytes = Vec::new();
        source
            .open_file(NAME)?
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= LIMIT, ".syncboxignore exceeds 64 KiB");
        Ok(Self::parse(std::str::from_utf8(&bytes)?))
    }

    fn parse(input: &str) -> Self {
        Self(
            input
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(|line| {
                    let pattern = line.strip_prefix('!').unwrap_or(line).trim_end_matches('/');
                    Rule {
                        negate: line.starts_with('!'),
                        directory: line.ends_with('/'),
                        rooted: pattern.contains('/'),
                        parts: pattern
                            .trim_start_matches('/')
                            .split('/')
                            .chain(pattern.ends_with("/**").then_some("*"))
                            .map(|part| part.chars().collect())
                            .collect(),
                    }
                })
                .collect(),
        )
    }

    pub(super) fn ignored(&self, path: &str, directory: bool) -> bool {
        if !directory && ephemeral(path) {
            return true;
        }
        if self.0.is_empty() {
            return false;
        }
        let parts: Vec<Vec<char>> = path.split('/').map(|part| part.chars().collect()).collect();
        self.0
            .iter()
            .rev()
            .find(|rule| {
                let names = if rule.rooted {
                    &parts[..]
                } else {
                    &parts[parts.len() - 1..]
                };
                (!rule.directory || directory)
                    && glob(
                        &rule.parts,
                        names,
                        |part| part == &['*', '*'],
                        |pattern, name| {
                            glob(pattern, name, |c| *c == '*', |p, c| *p == '?' || p == c)
                        },
                    )
            })
            .is_some_and(|rule| !rule.negate)
    }
}

#[test]
fn patterns_respect_scope_directory_and_precedence() {
    let rules =
        Rules::parse("# comment\n\n*.tmp\n!keep.tmp\n/root\ncache/\na/**/b?.txt\n!~$*.xlsx");
    for path in [
        "~$test.XLSX",
        "dir/~$file.docx",
        ".~lock.foo.ods#",
        "d/foo.tmp",
        "root",
        "a/b1.txt",
        "a/x/y/b2.txt",
    ] {
        assert!(rules.ignored(path, false), "{path}");
    }
    for path in [
        "# comment",
        "~$file.txt",
        "d/keep.tmp",
        "d/root",
        "cache",
        "a/b12.txt",
        "other/a/b1.txt",
    ] {
        assert!(!rules.ignored(path, false), "{path}");
    }
    assert!(rules.ignored("dir/cache", true));
}

fn glob<T>(
    pattern: &[T],
    input: &[T],
    star: impl Fn(&T) -> bool,
    matches: impl Fn(&T, &T) -> bool,
) -> bool {
    let (mut p, mut i) = (0, 0);
    let mut retry = None;
    while i < input.len() {
        if pattern.get(p).is_some_and(&star) {
            p += 1;
            retry = Some((p, i));
        } else if pattern.get(p).is_some_and(|item| matches(item, &input[i])) {
            p += 1;
            i += 1;
        } else if let Some((next, consumed)) = retry {
            p = next;
            i = consumed + 1;
            retry = Some((p, i));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(star)
}
