use crate::local::Verification as Verify;
use std::{
    collections::BTreeSet,
    io::{self, BufRead, Read},
};

use quick_xml::{
    Reader, XmlVersion,
    events::{BytesStart, Event, attributes::Attribute},
    name::{Namespace, NamespaceResolver, PrefixDeclaration, QName, ResolveResult},
};

use super::{Code, Documents, Resources, blank, extend, io_code, normalize_lines, signed_integer};
use crate::local::training_host::teacher::build::records::checked::as_io;

const EXPORT_10: &str = "http://www.mediawiki.org/xml/export-0.10/";
const EXPORT_11: &str = "http://www.mediawiki.org/xml/export-0.11/";
const XML: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS: &str = "http://www.w3.org/2000/xmlns/";

struct Input<'a, R> {
    inner: R,
    resources: &'a Resources,
    position: u64,
    event_start: u64,
    page: Option<(u64, u64)>,
}

impl<R: BufRead> Read for Input<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let input = self.fill_buf()?;
        let n = input.len().min(out.len());
        out[..n].copy_from_slice(&input[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Input<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.resources.check(0).map_err(as_io)?;
        let input = self.inner.fill_buf()?;
        let remaining = self
            .page
            .map_or(u64::MAX - self.position, |(start, limit)| {
                limit - (self.position - start)
            });
        if remaining == 0 && !input.is_empty() {
            return Err(as_io(Code::TooLarge));
        }
        let count = input
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        // quick-xml may grow the event buffer during this read. Include its
        // old allocation and space for geometric growth in the memory check.
        let event_bytes = u128::from(self.position - self.event_start) + count as u128;
        self.resources.check(2 * event_bytes + 256).map_err(as_io)?;
        Ok(&input[..count])
    }

    fn consume(&mut self, count: usize) {
        self.position += count as u64;
        self.inner.consume(count);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Element {
    Root,
    Page,
    Title,
    Namespace,
    Redirect,
    Revision,
    Text,
    Other,
}

#[derive(Default)]
struct Page {
    title: Option<Vec<u8>>,
    namespace: Option<Vec<u8>>,
    text: Option<Vec<u8>>,
    redirect: bool,
    revision: bool,
    deleted: bool,
}

impl Page {
    fn start(&mut self, element: Element, deleted: bool) -> Result<(), Code> {
        let duplicate = match element {
            Element::Title => self.title.replace(Vec::new()).is_some(),
            Element::Namespace => self.namespace.replace(Vec::new()).is_some(),
            Element::Text => {
                self.deleted |= deleted;
                self.text.replace(Vec::new()).is_some()
            }
            Element::Revision => {
                self.deleted |= deleted;
                std::mem::replace(&mut self.revision, true)
            }
            Element::Redirect => std::mem::replace(&mut self.redirect, true),
            _ => false,
        };
        if duplicate {
            return Err(Verify::WikiDuplicate.refuse());
        }
        Ok(())
    }

    fn emit<F: FnMut(u64, &str, &str) -> Result<(), Code>>(
        self,
        position: u64,
        documents: &mut Documents<F>,
        resources: &Resources,
    ) -> Result<(), Code> {
        let title = field(
            self.title.ok_or_else(|| Verify::WikiTitle.refuse())?,
            resources,
        )?;
        let ns = field(
            self.namespace
                .ok_or_else(|| Verify::WikiNamespace.refuse())?,
            resources,
        )?;
        if blank(&title) || !signed_integer(&ns) {
            return Err(Verify::WikiHeader.refuse());
        }
        if ns == "0"
            && !self.redirect
            && !self.deleted
            && let Some(text) = self.text
        {
            let text = field(text, resources)?;
            if !blank(&text) {
                documents.emit(position, &title, &text)?;
            }
        }
        Ok(())
    }
}

fn field(value: Vec<u8>, resources: &Resources) -> Result<String, Code> {
    let value = String::from_utf8(value).map_err(|_| Verify::WikiUtf8.refuse())?;
    resources.check(value.len() as u128 * 2)?;
    Ok(normalize_lines(&value))
}

fn strip_bom(input: &mut impl BufRead) -> Result<(), Code> {
    if input.fill_buf().map_err(io_code)?.first() == Some(&0xef) {
        // Only a BOM may start the prolog with this byte. Consume it even
        // when the decoded reader returns a single byte at a time.
        for expected in [0xef, 0xbb, 0xbf] {
            if input.fill_buf().map_err(io_code)?.first() != Some(&expected) {
                return Err(Verify::XmlBom.refuse());
            }
            input.consume(1);
        }
        if input.fill_buf().map_err(io_code)?.first() == Some(&0xef) {
            return Err(Verify::XmlDoubleBom.refuse());
        }
    }
    Ok(())
}

pub(super) fn read<F: FnMut(u64, &str, &str) -> Result<(), Code>>(
    decoded: &mut impl BufRead,
    depth: u64,
    documents: &mut Documents<F>,
    resources: &Resources,
) -> Result<(), Code> {
    strip_bom(decoded)?;
    let mut reader = Reader::from_reader(Input {
        inner: decoded,
        resources,
        position: 0,
        event_start: 0,
        page: None,
    });
    reader.config_mut().enable_all_checks(true);
    let mut namespaces = NamespaceResolver::default();
    namespaces.set_max_namespace_bindings(usize::MAX);
    let mut stack = Vec::new();
    let mut buffer = Vec::new();
    let mut root_namespace = None;
    let mut page = Page::default();
    let mut position = 0u64;
    loop {
        buffer.clear();
        let start = reader.buffer_position();
        reader.get_mut().event_start = start;
        let event = reader
            .read_event_into(&mut buffer)
            .map_err(|error| match error {
                quick_xml::Error::Io(error) => super::super::checked::io_code_ref(&error),
                _ => Verify::XmlEvent.refuse(),
            })?;
        let end = reader.buffer_position();
        let parent = stack.last().copied();
        match event {
            Event::Start(ref tag) | Event::Empty(ref tag) => {
                let level = stack.len() + 1;
                if level as u64 > depth {
                    return Err(Code::TooLarge);
                }
                namespaces.set_level(u16::try_from(level).map_err(|_| Code::TooLarge)?);
                let deleted = attributes(tag, &mut namespaces, resources)?;
                let (namespace, local) = namespaces.resolve_element(tag.name());
                let namespace = resolved(namespace)?;
                let element = match parent {
                    None => {
                        if root_namespace.is_some() || local.into_inner() != "mediawiki" {
                            return Err(Verify::WikiRoot.refuse());
                        }
                        root_namespace = Some(match namespace {
                            "" => "",
                            EXPORT_10 => EXPORT_10,
                            EXPORT_11 => EXPORT_11,
                            _ => return Err(Verify::WikiExport.refuse()),
                        });
                        Element::Root
                    }
                    Some(Element::Title | Element::Namespace | Element::Text) => {
                        return Err(Verify::WikiScalar.refuse());
                    }
                    Some(parent) if Some(namespace) == root_namespace => {
                        match (parent, local.into_inner()) {
                            (Element::Root, "page") => Element::Page,
                            (Element::Page, "title") => Element::Title,
                            (Element::Page, "ns") => Element::Namespace,
                            (Element::Page, "redirect") => Element::Redirect,
                            (Element::Page, "revision") => Element::Revision,
                            (Element::Revision, "text") => Element::Text,
                            _ => Element::Other,
                        }
                    }
                    _ => Element::Other,
                };
                if element == Element::Page {
                    if end - start > documents.record_bytes {
                        return Err(Code::TooLarge);
                    }
                    reader.get_mut().page = Some((start, documents.record_bytes));
                }
                page.start(element, deleted)?;
                if matches!(event, Event::Start(_)) {
                    resources.vec_room(&mut stack, 1)?;
                    stack.push(element);
                } else {
                    namespaces.pop();
                    if element == Element::Page {
                        return Err(Verify::WikiPage.refuse());
                    }
                }
            }
            Event::End(_) => {
                let element = stack.pop().ok_or_else(|| Verify::XmlClose.refuse())?;
                namespaces.pop();
                if element == Element::Page {
                    std::mem::take(&mut page).emit(position, documents, resources)?;
                    position = position.checked_add(1).ok_or(Code::TooLarge)?;
                    reader.get_mut().page = None;
                }
            }
            Event::Text(text) => {
                if text.contains("]]>") || parent.is_none() && !text.chars().all(xml_space) {
                    return Err(Verify::XmlText.refuse());
                }
                check_chars(&text)?;
                if let Some(value) = scalar(&mut page, parent) {
                    resources.check(text.len() as u128)?;
                    let normalized = text.xml10_content();
                    extend(
                        value,
                        normalized.as_bytes(),
                        documents.record_bytes,
                        resources,
                    )?;
                }
            }
            Event::CData(text) => {
                if parent.is_none() {
                    return Err(Verify::XmlCdata.refuse());
                }
                check_chars(&text)?;
                if let Some(value) = scalar(&mut page, parent) {
                    resources.check(text.len() as u128)?;
                    let normalized = text.xml10_content();
                    extend(
                        value,
                        normalized.as_bytes(),
                        documents.record_bytes,
                        resources,
                    )?;
                }
            }
            Event::GeneralRef(reference) => {
                if parent.is_none() {
                    return Err(Verify::XmlRef.refuse());
                }
                let character = decode_reference(&reference)?;
                if let Some(value) = scalar(&mut page, parent) {
                    let mut utf8 = [0; 4];
                    let text = character.encode_utf8(&mut utf8);
                    extend(value, text.as_bytes(), documents.record_bytes, resources)?;
                }
            }
            Event::Comment(comment) => {
                check_chars(&comment)?;
                if comment.ends_with('-') {
                    return Err(Verify::XmlComment.refuse());
                }
            }
            Event::PI(pi) => {
                xml_name(pi.target(), true)?;
                check_chars(pi.content())?;
                if pi.target().eq_ignore_ascii_case("xml") {
                    return Err(Verify::XmlInstruction.refuse());
                }
            }
            Event::Decl(decl) if start == 0 => declaration(&decl)?,
            Event::Decl(_) | Event::DocType(_) => return Err(Verify::XmlProlog.refuse()),
            Event::Eof if stack.is_empty() && root_namespace.is_some() => return Ok(()),
            Event::Eof => return Err(Verify::XmlEnd.refuse()),
        }
    }
}

fn scalar(page: &mut Page, parent: Option<Element>) -> Option<&mut Vec<u8>> {
    match parent {
        Some(Element::Title) => page.title.as_mut(),
        Some(Element::Namespace) => page.namespace.as_mut(),
        Some(Element::Text) => page.text.as_mut(),
        _ => None,
    }
}

fn xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\r' | '\n' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

fn check_chars(text: &str) -> Result<(), Code> {
    if !text.chars().all(xml_char) {
        return Err(Verify::XmlCharacters.refuse());
    }
    Ok(())
}

fn xml_name(text: &str, allow_colon: bool) -> Result<(), Code> {
    let start = |c: char| {
        allow_colon && c == ':'
            || matches!(c,
            'A'..='Z' | '_' | 'a'..='z' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}'
            | '\u{f8}'..='\u{2ff}' | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}'
            | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}'
            | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}'
            | '\u{10000}'..='\u{effff}')
    };
    let mut chars = text.chars();
    if !chars.next().is_some_and(start)
        || !chars.all(|c| start(c) || matches!(c, '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}'))
    {
        return Err(Verify::XmlName.refuse());
    }
    Ok(())
}

fn qualified_name(text: &str) -> Result<(), Code> {
    if let Some((prefix, local)) = text.split_once(':') {
        xml_name(prefix, false)?;
        xml_name(local, false)
    } else {
        xml_name(text, false)
    }
}

fn resolved(result: ResolveResult<'_>) -> Result<&str, Code> {
    match result {
        ResolveResult::Unbound => Ok(""),
        ResolveResult::Bound(Namespace(uri)) => Ok(uri),
        ResolveResult::Unknown(_) => Err(Verify::XmlNamespace.refuse()),
    }
}

fn decode_reference(reference: &str) -> Result<char, Code> {
    let (radix, digits) = match reference {
        "lt" => return Ok('<'),
        "gt" => return Ok('>'),
        "amp" => return Ok('&'),
        "apos" => return Ok('\''),
        "quot" => return Ok('"'),
        _ => {
            let number = reference
                .strip_prefix('#')
                .ok_or_else(|| Verify::XmlEntity.refuse())?;
            number
                .strip_prefix('x')
                .map_or((10, number), |digits| (16, digits))
        }
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(Verify::XmlDigits.refuse());
    }
    u32::from_str_radix(digits, radix)
        .ok()
        .and_then(char::from_u32)
        .filter(|&c| xml_char(c))
        .ok_or_else(|| Verify::XmlCodepoint.refuse())
}

fn next_attribute<'a>(input: &mut &'a str) -> Result<Option<(&'a str, &'a str)>, Code> {
    let rest = input.trim_start_matches(xml_space);
    if rest.is_empty() {
        return Ok(None);
    }
    if rest.len() == input.len() {
        return Err(Verify::XmlSpace.refuse());
    }
    let split = rest
        .find(|c| c == '=' || xml_space(c))
        .ok_or_else(|| Verify::XmlKey.refuse())?;
    let (key, tail) = rest.split_at(split);
    let tail = tail
        .trim_start_matches(xml_space)
        .strip_prefix('=')
        .ok_or_else(|| Verify::XmlEquals.refuse())?;
    let tail = tail.trim_start_matches(xml_space);
    let quote = tail
        .chars()
        .next()
        .filter(|c| matches!(c, '\'' | '"'))
        .ok_or_else(|| Verify::XmlQuote.refuse())?;
    let (value, rest) = tail[1..]
        .split_once(quote)
        .ok_or_else(|| Verify::XmlQuoteEnd.refuse())?;
    *input = rest;
    Ok(Some((key, value)))
}

fn declaration(raw: &str) -> Result<(), Code> {
    let mut fields = raw
        .strip_prefix("xml")
        .ok_or_else(|| Verify::XmlDeclaration.refuse())?;
    if next_attribute(&mut fields)? != Some(("version", "1.0")) {
        return Err(Verify::XmlVersion.refuse());
    }
    let mut next = next_attribute(&mut fields)?;
    if let Some(("encoding", value)) = next {
        if !value.eq_ignore_ascii_case("UTF-8") {
            return Err(Verify::XmlEncoding.refuse());
        }
        next = next_attribute(&mut fields)?;
    }
    if let Some(("standalone", "yes" | "no")) = next {
        next = next_attribute(&mut fields)?;
    }
    if next.is_some() {
        return Err(Verify::XmlFields.refuse());
    }
    Ok(())
}

fn attributes(
    tag: &BytesStart<'_>,
    namespaces: &mut NamespaceResolver,
    resources: &Resources,
) -> Result<bool, Code> {
    qualified_name(tag.name().0)?;
    if tag.name().prefix().is_some_and(|prefix| prefix.is_xmlns()) {
        return Err(Verify::XmlPrefix.refuse());
    }
    let mut raw = tag.attributes_raw();
    let mut keys = BTreeSet::new();
    let mut ordinary = Vec::new();
    let mut deleted = false;
    while let Some((key, value)) = next_attribute(&mut raw)? {
        resources.check(1024 + value.len() as u128 * 3)?;
        qualified_name(key)?;
        check_chars(value)?;
        if value.contains('<') || !keys.insert(key) {
            return Err(Verify::XmlAttributes.refuse());
        }
        let mut tail = value;
        while let Some((_, rest)) = tail.split_once('&') {
            let (reference, rest) = rest
                .split_once(';')
                .ok_or_else(|| Verify::XmlSemicolon.refuse())?;
            decode_reference(reference)?;
            tail = rest;
        }
        let key = QName(key);
        if let Some(binding) = key.as_namespace_binding() {
            let value = Attribute {
                key,
                value: value.into(),
            }
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| Verify::XmlValue.refuse())?;
            if matches!(binding, PrefixDeclaration::Named(_)) && value.is_empty()
                || matches!(binding, PrefixDeclaration::Default)
                    && matches!(value.as_ref(), XML | XMLNS)
            {
                return Err(Verify::XmlReserved.refuse());
            }
            namespaces
                .add(binding, Namespace(&value))
                .map_err(|_| Verify::XmlBinding.refuse())?;
        } else {
            deleted |= key.0 == "deleted";
            resources.vec_room(&mut ordinary, 1)?;
            ordinary.push(key);
        }
    }
    keys.clear();
    let mut expanded = BTreeSet::new();
    for key in ordinary {
        resources.check(1024)?;
        let (namespace, local) = namespaces.resolve_attribute(key);
        if !expanded.insert((resolved(namespace)?, local.into_inner())) {
            return Err(Verify::XmlExpanded.refuse());
        }
    }
    Ok(deleted)
}
