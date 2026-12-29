use std::collections::BTreeSet;

use super::{PACKED_BOUNDARY_TEST, PROJECTION_RATE_TEST, cuda_source_with_test};

fn identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn tokens(mut source: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    loop {
        source = source.trim_start();
        let Some(first) = source.chars().next() else {
            return tokens;
        };
        if let Some(comment) = source.strip_prefix("//") {
            source = comment.split_once('\n').map_or("", |(_, rest)| rest);
        } else if let Some(comment) = source.strip_prefix("/*") {
            source = comment.split_once("*/").unwrap().1;
        } else if matches!(first, '"' | '\'') {
            let mut chars = source[1..].char_indices();
            loop {
                let (index, ch) = chars.next().unwrap();
                if ch == first {
                    source = &source[index + 2..];
                    break;
                }
                if ch == '\\' {
                    chars.next().unwrap();
                }
            }
        } else {
            let len = if identifier_byte(source.as_bytes()[0]) {
                source
                    .bytes()
                    .position(|byte| !identifier_byte(byte))
                    .unwrap_or(source.len())
            } else {
                first.len_utf8()
            };
            tokens.push(&source[..len]);
            source = &source[len..];
        }
    }
}

// Find the matching delimiter in tokens after an opening delimiter.
// The same scan works in reverse to find the start of template arguments.
fn matching_delimiter<'a>(
    tokens: impl Iterator<Item = &'a &'a str>,
    open: &str,
    close: &str,
) -> Option<usize> {
    let mut depth = 1;
    for (index, &token) in tokens.enumerate() {
        if token == open {
            depth += 1;
        } else if token == close {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn definitions<'a>(tokens: &[&'a str]) -> BTreeSet<&'a str> {
    let mut names = BTreeSet::new();
    for (index, &token) in tokens.iter().enumerate() {
        let rest = &tokens[index + 1..];
        if let ("using", [name, "=", ..]) = (token, rest) {
            names.insert(*name);
        }
        if matches!(token, "__device__" | "__global__")
            && let Some(open) = rest.iter().position(|&part| part == "(")
            && let Some(name) = open.checked_sub(1).map(|name| rest[name])
        {
            let parameters = &rest[open + 1..];
            if let Some(close) = matching_delimiter(parameters.iter(), "(", ")")
                && parameters.get(close + 1) == Some(&"{")
            {
                names.insert(name);
            }
        }
    }
    names
}

fn call_names<'a>(tokens: &[&'a str]) -> BTreeSet<&'a str> {
    // Fixture call syntax is name(...) or name<...>(...). Aliases used
    // as casts are checked too. Skip the C++ syntax that uses parentheses.
    let mut names = BTreeSet::new();
    for (index, &token) in tokens.iter().enumerate() {
        if token != "(" {
            continue;
        }
        let mut preceding = tokens[..index].iter().rev();
        let name = match preceding.next() {
            Some(&">") => matching_delimiter(preceding.clone(), ">", "<")
                .and_then(|arguments| preceding.nth(arguments + 1)),
            name => name,
        };
        if let Some(&name) = name
            && name.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
            && !matches!(name, "for" | "if" | "static_cast")
        {
            names.insert(name);
        }
    }
    names
}

#[test]
fn resident_head_mass_replay_uses_separate_accounting() {
    let tile_call = |entry| {
        let (_, body) = crate::CUDA_SOURCE.split_once(entry).unwrap();
        let (_, args) = body.split_once("project_shared_tile<").unwrap();
        args.split_once('>').unwrap().0
    };
    assert_ne!(
        tile_call("void head_project_tile_peak("),
        tile_call("void head_project_tile_mass("),
        "the mass replay needs a separate shared-tile accounting mode"
    );
}

#[test]
fn appended_cuda_calls_have_definitions() {
    for (file, appended) in [
        ("packed_boundary_test.cu", PACKED_BOUNDARY_TEST),
        ("projection_rate.cu", PROJECTION_RATE_TEST),
    ] {
        let source = cuda_source_with_test(appended);
        let defined = definitions(&tokens(&source));
        let calls = call_names(&tokens(appended));
        let missing: Vec<_> = calls.difference(&defined).copied().collect();
        assert!(
            missing.is_empty(),
            "{file} calls undefined names {missing:?}"
        );
    }
}
