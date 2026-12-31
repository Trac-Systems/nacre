//! The browser dashboard: embedded files for the TCP listener and the
//! launcher side of `nacre dashboard`.
//!
//! The files are public and hold no node data. Everything a page shows comes
//! from the scoped operations, after a ticket exchange (spec 13 §§1.2 and 5).

use std::{fmt::Write as _, sync::OnceLock};

use hyper::{HeaderMap, Method, header};
use nacre_text::JsonValue as Json;

use super::{
    http,
    manifest::{OPERATIONS, Operation},
    registry,
};

mod open;
#[cfg(all(test, unix))]
mod tests;

pub(super) use open::run;

const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";

struct Asset {
    path: &'static str,
    mime: &'static str,
    body: &'static [u8],
}

macro_rules! assets {
    ($($path:literal $mime:expr => $file:literal),* $(,)?) => {
        &[$(Asset {
            path: $path,
            mime: $mime,
            body: include_bytes!(concat!("dashboard/", $file)),
        }),*]
    };
}

const ASSETS: &[Asset] = assets![
    "/" HTML => "index.html",
    "/app.css" CSS => "app.css",
    "/app.js" JS => "app.js",
    "/api.js" JS => "api.js",
    "/bounties.js" JS => "bounties.js",
    "/charts.js" JS => "charts.js",
    "/consent.js" JS => "consent.js",
    "/dom.js" JS => "dom.js",
    "/edits.js" JS => "edits.js",
    "/files.js" JS => "files.js",
    "/format.js" JS => "format.js",
    "/hash.js" JS => "hash.js",
    "/locks.js" JS => "locks.js",
    "/money.js" JS => "money.js",
    "/nbe.js" JS => "nbe.js",
    "/owner.js" JS => "owner.js",
    "/payments.js" JS => "payments.js",
    "/plan.js" JS => "plan.js",
    "/risk.js" JS => "risk.js",
    "/service.js" JS => "service.js",
    "/state.js" JS => "state.js",
    "/theme.js" JS => "theme.js",
    "/training-keys.js" JS => "training-keys.js",
    "/training.js" JS => "training.js",
    "/tx.js" JS => "tx.js",
    "/ui.js" JS => "ui.js",
    "/views/advanced.js" JS => "views/advanced.js",
    "/views/blocks.js" JS => "views/blocks.js",
    "/views/home.js" JS => "views/home.js",
    "/views/mining.js" JS => "views/mining.js",
    "/views/model.js" JS => "views/model.js",
    "/views/network.js" JS => "views/network.js",
    "/views/serve.js" JS => "views/serve.js",
    "/views/settings.js" JS => "views/settings.js",
    "/views/training.js" JS => "views/training.js",
    "/views/wallet.js" JS => "views/wallet.js",
    "/views/work.js" JS => "views/work.js",
    "/logo.svg" "image/svg+xml" => "logo.svg",
    "/fonts/exo.woff2" "font/woff2" => "fonts/exo.woff2",
    "/fonts/OFL-Exo.txt" "text/plain; charset=utf-8" => "fonts/OFL-Exo.txt",
];
const MANIFEST: &str = "/operations.json";

/// One file reply. It never depends on the request beyond its fixed path.
pub(super) struct Served {
    mime: &'static str,
    body: &'static [u8],
    head_only: bool,
}

impl Served {
    pub(super) fn body(&self) -> &'static [u8] {
        if self.head_only { &[] } else { self.body }
    }

    pub(super) fn head(&self) -> String {
        static HUB: OnceLock<Option<String>> = OnceLock::new();
        let hub = HUB.get_or_init(|| {
            std::env::var("AGENT_HUB_ORIGIN")
                .ok()
                .filter(|origin| loopback_origin(origin))
        });
        head(self.mime, self.body.len(), hub.as_deref())
    }
}

/// AgentHub shows the page in a frame and passes its own origin to the node
/// it starts. Accept exactly one loopback origin. Anything else could add
/// policy text to the header.
fn loopback_origin(origin: &str) -> bool {
    origin
        .strip_prefix("http://127.0.0.1:")
        .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()) && !port.starts_with('0'))
        .is_some_and(|port| port.parse::<u16>().is_ok())
}

fn head(mime: &str, length: usize, hub: Option<&str>) -> String {
    let mut head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {length}\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; \
         font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; \
         form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'; \
         frame-ancestors "
    );
    match hub {
        Some(origin) => write!(head, "'self' {origin}\r\n").expect("write to string"),
        None => head.push_str("'none'\r\nX-Frame-Options: DENY\r\n"),
    }
    head.push_str(
        "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nCross-Origin-Opener-Policy: same-origin\r\n\
         Permissions-Policy: camera=(), geolocation=(), microphone=(), payment=(), usb=()\r\n\
         Connection: close\r\n\r\n",
    );
    head
}

/// Answer a GET or HEAD for one of our own paths. Every other request falls
/// through to the JSON binding and its errors.
pub(super) fn serve(
    method: &Method,
    version: &str,
    target: &str,
    headers: &HeaderMap,
    host: &str,
) -> Option<Served> {
    let head_only = *method == Method::HEAD;
    if !head_only && *method != Method::GET
        || version != "HTTP/1.1"
        || http::single(headers, header::HOST) != Some(host.as_bytes())
        || headers.contains_key(header::TRANSFER_ENCODING)
        || headers.contains_key(header::AUTHORIZATION)
        || !matches!(
            http::single(headers, header::CONTENT_LENGTH),
            None | Some(b"0")
        )
    {
        return None;
    }
    let (mime, body) = if target == MANIFEST {
        (http::JSON, manifest())
    } else {
        let asset = ASSETS.iter().find(|asset| asset.path == target)?;
        (asset.mime, asset.body)
    };
    Some(Served {
        mime,
        body,
        head_only,
    })
}

/// What this build runs, so a page can tell a refused request from an
/// operation that is not there yet.
fn manifest() -> &'static [u8] {
    static MANIFEST: OnceLock<String> = OnceLock::new();
    MANIFEST
        .get_or_init(|| {
            object([
                ("version", text(env!("CARGO_PKG_VERSION"))),
                (
                    "operations",
                    Json::Object(
                        OPERATIONS
                            .iter()
                            .map(|row| (row.name.to_owned(), describe(row)))
                            .collect(),
                    ),
                ),
            ])
            .to_json()
            .expect("static operation list fits JSON limits")
        })
        .as_bytes()
}

fn describe(row: &Operation) -> Json {
    let (result, job) = row.output.schemas();
    object([
        ("role", text(row.role.code())),
        ("money", Json::Bool(row.money_sensitive)),
        ("result", text(job.unwrap_or(result))),
        ("job", Json::Bool(row.output.schemas().1.is_some())),
        ("served", Json::Bool(registry::has_owner(row.name))),
        ("terminal", Json::Bool(super::cli::terminal(row.name))),
        (
            "fields",
            Json::Array(
                row.fields()
                    .map(|field| {
                        object([
                            ("name", text(field.name)),
                            ("schema", text(field.schema)),
                            ("required", Json::Bool(field.required)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn text(value: impl AsRef<str>) -> Json {
    Json::String(value.as_ref().to_owned())
}

fn object<const N: usize>(fields: [(&str, Json); N]) -> Json {
    Json::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}
