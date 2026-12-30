//! NBE interface to the supervised Intercom and Protomux transport.
//!
//! Configure one local [Hello] per selected [Net] in the supervisor's
//! `SidecarConfig.domains`. The sidecar negotiates it automatically on
//! each peer connection. A [Channel] name alone cannot identify genesis.
//!
//! Use [Locate::from_history] and [Locate::reply] with a single work-chain
//! view. [Page::check_for] checks the response and returns the resume point
//! when there are more IDs. Use [Get::from_inventory] for known lengths
//! and [Data::check_for] to bind each part to its request and expected total.
//! Use [Download] for staged pieces and [DisputedHistory] to collect the
//! header, body and evidence for a sibling by its exact ID. The node still
//! applies the owning rules before using or re-serving a result.
#![forbid(unsafe_code)]

pub mod exchange;
pub mod framing;
pub mod gossip;
mod inline;
pub mod locator;
pub mod message;
pub mod private;
mod quota;
pub mod recovery;
pub mod relay;
pub mod sample;
pub mod transfer;

#[cfg(any(unix, windows))]
mod supervisor;

pub use exchange::{Exchange, Packet};
pub use gossip::{Inv, Net};
pub use locator::{Control, DataProtocol, Find, Hello, Locate, Page, Point, Points, Route};
pub use message::{
    AckStatus, Channel, CoreMessage, Message, Payload, RelayKeys, RelayMode, SidecarMessage,
    StatsReply,
};
pub use recovery::{DisputedHistory, Download};
#[cfg(any(unix, windows))]
pub use recovery::{StagedDownload, StagingQuota};
pub use relay::RelayLimits;
#[cfg(windows)]
#[doc(hidden)]
pub use supervisor::serve_test_seen_storage;
#[cfg(unix)]
pub use supervisor::transport_public_key;
#[cfg(any(unix, windows))]
pub use supervisor::{PendingRequest, Sidecar, SidecarConfig};
pub use transfer::{Data, Get, Part, PeerHints};
