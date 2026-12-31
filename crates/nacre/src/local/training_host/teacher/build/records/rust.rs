use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};

pub(super) fn checked_block(text: &str) -> bool {
    let Some((code, rest)) = block(text) else {
        return false;
    };
    if block(rest).is_some() {
        return false;
    }
    let Ok(stream) = code.parse::<TokenStream>() else {
        return false;
    };
    let mut pending = vec![stream];
    let mut has_test = false;
    let mut has_assertion = false;
    while let Some(stream) = pending.pop() {
        let tokens: Vec<_> = stream.into_iter().collect();
        has_test = has_test || test_function(&tokens);
        for (index, token) in tokens.iter().enumerate() {
            match token {
                TokenTree::Group(group) => pending.push(group.stream()),
                TokenTree::Ident(ident) if !has_assertion => {
                    has_assertion = matches!(
                        ident.to_string().as_str(),
                        "assert"
                            | "assert_eq"
                            | "assert_ne"
                            | "debug_assert"
                            | "debug_assert_eq"
                            | "debug_assert_ne"
                    ) && matches!(tokens.get(index + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!');
                }
                _ => {}
            }
            if has_test && has_assertion {
                return true;
            }
        }
    }
    false
}

fn block(text: &str) -> Option<(&str, &str)> {
    let (_, rest) = text.split_once("```rust")?;
    let (_, rest) = rest.split_once('\n')?;
    rest.split_once("```")
}

fn attribute(tokens: &[TokenTree]) -> Option<(&Group, &[TokenTree])> {
    match tokens {
        [TokenTree::Punct(hash), TokenTree::Group(group), rest @ ..]
            if hash.as_char() == '#' && group.delimiter() == Delimiter::Bracket =>
        {
            Some((group, rest))
        }
        _ => None,
    }
}

fn test_function(mut tokens: &[TokenTree]) -> bool {
    let mut test = false;
    while let [_, tail @ ..] = tokens {
        if let Some((group, rest)) = attribute(tokens) {
            let mut inside = group.stream().into_iter();
            test |= matches!(inside.next(), Some(TokenTree::Ident(ident)) if ident == "test")
                && inside.next().is_none();
            tokens = rest;
            continue;
        }
        if test && starts_function(tokens) {
            return true;
        }
        test = false;
        tokens = tail;
    }
    false
}

fn starts_function(mut tokens: &[TokenTree]) -> bool {
    for qualifier in ["pub", "async"] {
        if matches!(tokens.first(), Some(TokenTree::Ident(ident)) if ident == qualifier) {
            tokens = &tokens[1..];
        }
    }
    matches!(tokens, [TokenTree::Ident(function), TokenTree::Ident(_), ..] if function == "fn")
}
