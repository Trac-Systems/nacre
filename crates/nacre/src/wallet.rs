//! Private terminal wallet custody.

use std::{
    collections::HashSet,
    path::Path,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::MetadataExt,
};

use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, Hash, HashContext, Reader, VarU64, h,
};
use nacre_crypto::{HybridSecretKey, Net, PublicKey, RecoverySeed, keystore};
#[cfg(windows)]
use nacre_host::windows::{
    capacity::{DiskBudget, DiskGrowth, FileIdentity},
    commit::{
        Barrier, CommitOptions, Journal, Operation, Progress, PublishError, RecoveryReceipt,
        RecoveryState, StorageAllowance, StorageCharge,
    },
    console::{PrivateConsole, PrivateLine, cancellation_requested},
    files::{Directory, Name, PinnedFile, ReaderShare, is_sharing_violation},
    lease::{Lease, Mode as LeaseMode},
    process::{Cancellation, install_console_cancel},
};
use nacre_ledger::AuthRule;
#[cfg(unix)]
use rustix::fs::{FlockOperation, Mode, OFlags};

#[allow(
    dead_code,
    reason = "The standalone fixtures use selected wallet entry points"
)]
#[path = "wallet/custody.rs"]
mod custody;
#[allow(
    unused_imports,
    reason = "The standalone fixtures use selected wallet entry points"
)]
pub(super) use custody::{
    Chain, RecoveryFile, add_account, backup, discard_recovery_phrase, restore_backup,
    restore_phrase, save_recovery_phrase, unlock_indexed,
};

#[allow(
    dead_code,
    reason = "The standalone fixtures use selected wallet entry points"
)]
#[path = "wallet/public.rs"]
pub(super) mod public;

/// The private custody directory that holds the keystore, its public account
/// index and the watch lists.
#[cfg(unix)]
pub(super) type CustodyDir = File;
#[cfg(windows)]
pub(super) type CustodyDir = Directory;

const VERSION: u16 = 1;
const KDF_MEMORY: usize = 262_144 * 1024;
/// The bytes a plain `yes` confirmation reads, as `approve` bounds it.
const CONFIRMATION_BYTES: usize = b"yes".len() * 3;
const ARGON2_WORK: u64 = 262_144 * 3;
const HYBRID_KEY_WORK: u64 = 4096;
const HYBRID_BYTES: usize = 1 + 1952 + 32;
pub(super) const MAX_ACCOUNTS: u64 = 4096;
pub(super) const MAX_ROTATIONS: u64 = 256;
pub(super) const MAX_COORDINATES: u64 = 4096;
pub(super) const MAX_CREDENTIALS: u64 = 64;
const GAP_LIMIT: u32 = 20;
const SESSION_START: u16 = 1000;
const MAX_LABEL: usize = 128;

type Label = BoundedString<MAX_LABEL>;
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Error {
    Cancelled,
    PasswordRequired,
    PassphraseRequired,
    WrongAccount,
    WrongNet,
    InvalidDescriptor,
    UnsupportedDescriptor,
    DuplicateAccount,
    AccountExists,
    WatchOnly,
    Authentication,
    InvalidFile,
    Memory,
    Disk,
    Work,
    Duration,
    Expired,
    Gap,
    #[allow(
        dead_code,
        reason = "The standalone fixtures supply their own account lookup"
    )]
    ChainLookup,
    IndexExhausted,
    Busy,
    /// Reopen the journal to reconcile a save.
    #[cfg(windows)]
    RecoveryRequired,
    #[cfg(windows)]
    DestinationOccupied,
    /// The requested ciphertext is visible after a save error.
    #[cfg(windows)]
    Published,
    #[cfg(unix)]
    TerminalOpen {
        open: rustix::io::Errno,
        fallback: rustix::io::Errno,
    },
    /// The private console could not be opened for a human interaction.
    #[cfg(windows)]
    TerminalOpen {
        code: Option<i32>,
        kind: std::io::ErrorKind,
    },
    NativeIo {
        code: Option<i32>,
        kind: std::io::ErrorKind,
    },
    Io,
    Crypto,
}

impl Error {
    // Keep the OS error code while retaining the wallet's copyable error type.
    fn native_io(error: std::io::Error) -> Self {
        Self::NativeIo {
            code: error.raw_os_error(),
            kind: error.kind(),
        }
    }
}

impl From<nacre_codec::Error> for Error {
    fn from(_: nacre_codec::Error) -> Self {
        Self::InvalidDescriptor
    }
}

impl From<nacre_crypto::Error> for Error {
    fn from(error: nacre_crypto::Error) -> Self {
        match error {
            nacre_crypto::Error::Authentication => Self::Authentication,
            nacre_crypto::Error::InvalidEncoding | nacre_crypto::Error::InvalidKeystore => {
                Self::InvalidFile
            }
            nacre_crypto::Error::Io => Self::Io,
            nacre_crypto::Error::InvalidMnemonic => Self::InvalidDescriptor,
            _ => Self::Crypto,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Account {
    pub(super) net: Net,
    pub(super) id: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Prompt {
    KeystorePassword,
    RecoveryPassphrase,
}

pub(super) trait PrivateTerminal {
    /// Display once on the private terminal. The borrow ends with the call.
    fn show_recovery_phrase(&mut self, phrase: &str) -> Result<()>;
    /// The terminal owns and clears any secret input buffers.
    fn secret(&mut self, prompt: Prompt) -> Result<&str>;
    fn required_passphrase(&mut self) -> Result<&str> {
        self.secret(Prompt::RecoveryPassphrase)
    }
    fn recovery_phrase(&mut self) -> Result<&str> {
        Err(Error::Cancelled)
    }
    fn warn(&mut self, _message: &str) -> Result<()> {
        Ok(())
    }
    fn repeat_password(&mut self) -> Result<&str> {
        self.secret(Prompt::KeystorePassword)
    }
    fn clear_secret(&mut self) {}
    fn confirm_account(&mut self, account: Account) -> Result<()>;
    /// An owned cancellation probe can be polled while input is borrowed.
    fn cancellation(&self) -> impl Fn() -> bool + 'static {
        || false
    }
}

#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The standalone wallet fixture uses a terminal double"
)]
pub(super) struct ConsoleTerminal {
    // Drop order matters. Restore the terminal before closing the descriptor.
    input: SecretLine,
    _mode: TerminalMode,
    tty: File,
    deadline: Instant,
    input_bytes: usize,
}

/// Owned private input that is wiped when dropped.
#[derive(Default)]
struct SecretLine(Vec<u8>);

#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "The Windows console reads whole lines through PrivateLine"
    )
)]
impl SecretLine {
    fn push(&mut self, byte: u8, budget: usize) -> Result<()> {
        if self.0.len() == self.0.capacity() {
            let capacity = self.0.capacity();
            let limit = budget.checked_sub(capacity).ok_or(Error::Memory)?;
            let next = capacity.saturating_mul(2).max(1).min(limit);
            if next <= self.0.len() {
                return Err(Error::Memory);
            }
            let mut input = Self::default();
            input.0.try_reserve_exact(next).map_err(|_| Error::Memory)?;
            input.0.extend_from_slice(&self.0);
            *self = input;
        }
        self.0.push(byte);
        Ok(())
    }

    fn clear_last(&mut self) {
        // Remove a whole UTF-8 character, including a partial sequence.
        while let Some(last) = self.0.last_mut() {
            let continuation = *last & 0xc0 == 0x80;
            erase(last);
            self.0.pop();
            if !continuation {
                break;
            }
        }
    }
}

impl Drop for SecretLine {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            erase(byte);
        }
    }
}

#[allow(unsafe_code)]
fn erase(byte: &mut u8) {
    // SAFETY: Each byte is initialized and exclusively borrowed.
    unsafe { std::ptr::write_volatile(byte, 0) };
}

#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The standalone wallet fixture uses a terminal double"
)]
impl ConsoleTerminal {
    pub(super) fn open() -> Result<Self> {
        use std::{io::IsTerminal, os::fd::AsRawFd};

        let private_terminal = |fd| {
            let tty = File::from(fd);
            if !tty.is_terminal() || !foreground(tty.as_raw_fd()) {
                return Err(rustix::io::Errno::NOTTY);
            }
            Ok(tty)
        };
        let flags = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NOFOLLOW;
        let tty = match rustix::fs::open("/dev/tty", flags, Mode::empty()) {
            Ok(fd) => private_terminal(fd).map_err(|_| Error::Io)?,
            Err(open) => {
                // Some hosts give the process its controlling terminal as an
                // inherited descriptor and deny opening the /dev/tty alias.
                let fallback = (|| {
                    let fd = rustix::io::fcntl_dupfd_cloexec(std::io::stdin(), 3)?;
                    let status = rustix::fs::fcntl_getfl(&fd)?;
                    if status & OFlags::RWMODE != OFlags::RDWR {
                        return Err(rustix::io::Errno::NOTTY);
                    }
                    private_terminal(fd)
                })();
                fallback.map_err(|fallback| Error::TerminalOpen { open, fallback })?
            }
        };
        Ok(Self {
            _mode: TerminalMode::private(tty.as_raw_fd())?,
            tty,
            deadline: Instant::now() + INTERACTION,
            input: SecretLine::default(),
            input_bytes: 0,
        })
    }

    pub(super) fn reserve_input_memory(&mut self, memory_bytes: usize) -> usize {
        self.input_bytes = memory_bytes.saturating_sub(KDF_MEMORY) / 2;
        memory_bytes - self.input_bytes
    }

    /// Allow the typed `yes` of a plain confirmation that derives no key, so
    /// it needs no memory reserved for password derivation.
    pub(super) fn reserve_confirmation(&mut self) {
        self.input_bytes = self.input_bytes.max(CONFIRMATION_BYTES);
    }

    pub(super) fn approve(&mut self, text: &str) -> Result<()> {
        let mut prompt = text.to_owned();
        prompt.push_str("\nType yes to confirm. ");
        let answer = self
            .read(&prompt, self.input_bytes.min(b"yes".len() * 3))
            .map_err(|error| match error {
                Error::Memory => Error::Cancelled,
                other => other,
            })?;
        if answer.0 == b"yes" {
            Ok(())
        } else {
            Err(Error::Cancelled)
        }
    }

    /// Show a review and return the line typed in reply, up to `max` bytes.
    /// The caller compares it with the exact value it requires.
    #[allow(
        dead_code,
        reason = "The standalone account test does not record upgrade decisions"
    )]
    pub(super) fn confirm_typed(&mut self, text: &str, max: usize) -> Result<String> {
        let prompt = format!("{text}\nType the full value to confirm. ");
        let answer =
            self.read(&prompt, self.input_bytes.min(max))
                .map_err(|error| match error {
                    Error::Memory => Error::Cancelled,
                    other => other,
                })?;
        String::from_utf8(answer.0.clone()).map_err(|_| Error::Cancelled)
    }

    pub(super) fn check_foreground(&self) -> Result<()> {
        use std::os::fd::AsRawFd;

        if Instant::now() >= self.deadline {
            return Err(Error::Expired);
        }
        if foreground(self.tty.as_raw_fd()) {
            Ok(())
        } else {
            Err(Error::Cancelled)
        }
    }

    // Discard type-ahead without losing a cancellation during preparation.
    pub(super) fn discard_early_input(&mut self) -> Result<()> {
        self.check_foreground()?;
        while self.unlock_input_ready(Duration::ZERO)? {
            self.check_foreground()?;
            let mut byte = [0];
            let count = self.tty.read(&mut byte).map_err(|_| Error::Cancelled)?;
            let cancelled = matches!(byte[0], 3 | 4 | 27);
            erase(&mut byte[0]);
            if cancelled || count == 0 {
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    }

    fn read(&mut self, prompt: &str, budget: usize) -> Result<SecretLine> {
        self.clear_secret();
        self.check_foreground()?;
        self.discard_early_input()?;
        let result = (|| {
            self.tty
                .write_all(prompt.as_bytes())
                .and_then(|()| self.tty.flush())
                .map_err(|_| Error::Io)?;
            let mut line = SecretLine::default();
            loop {
                let mut byte = [0];
                self.check_foreground()?;
                if !self.unlock_input_ready(Duration::from_secs(1))? {
                    continue;
                }
                let count = self.tty.read(&mut byte).map_err(|_| Error::Cancelled)?;
                let value = byte[0];
                erase(&mut byte[0]);
                match (count, value) {
                    (0, _) | (_, 3 | 4 | 27) => return Err(Error::Cancelled),
                    (_, b'\r' | b'\n') => return Ok(line),
                    (_, 8 | 127) => line.clear_last(),
                    (_, 0..=31) => return Err(Error::Cancelled),
                    _ => line.push(value, budget)?,
                }
            }
        })();
        self.tty.write_all(b"\n").map_err(|_| Error::Io)?;
        result
    }
}

#[cfg(unix)]
impl PrivateTerminal for ConsoleTerminal {
    fn show_recovery_phrase(&mut self, phrase: &str) -> Result<()> {
        use std::os::fd::AsRawFd;

        if !foreground(self.tty.as_raw_fd()) {
            return Err(Error::Cancelled);
        }
        self.clear_secret();
        self.tty
            .write_all(
                b"Record this recovery phrase and retain any recovery passphrase privately.\n",
            )
            .and_then(|()| self.tty.write_all(phrase.as_bytes()))
            .and_then(|()| self.tty.write_all(b"\n"))
            .map_err(|_| Error::Io)
    }

    fn secret(&mut self, prompt: Prompt) -> Result<&str> {
        let prompt = match prompt {
            Prompt::KeystorePassword => "Keystore password: ",
            Prompt::RecoveryPassphrase => "Recovery passphrase (empty for none): ",
        };
        self.read_secret(prompt, self.input_bytes)
    }

    fn required_passphrase(&mut self) -> Result<&str> {
        let mut prompt =
            "This wallet has a recovery passphrase. Enter it now. Do not enter recovery words. ";
        loop {
            if !self.read_secret(prompt, self.input_bytes)?.is_empty() {
                break;
            }
            prompt = "Passphrase required. Enter it or cancel. ";
        }
        std::str::from_utf8(&self.input.0).map_err(|_| Error::Cancelled)
    }

    fn recovery_phrase(&mut self) -> Result<&str> {
        self.read_secret("Recovery phrase: ", self.input_bytes.min(24 * 9 * 4))
    }

    fn warn(&mut self, message: &str) -> Result<()> {
        self.check_foreground()?;
        writeln!(self.tty, "{message}")
            .and_then(|()| self.tty.flush())
            .map_err(Error::native_io)
    }

    fn repeat_password(&mut self) -> Result<&str> {
        self.read_secret("Repeat keystore password: ", self.input_bytes)
    }

    fn clear_secret(&mut self) {
        self.input = SecretLine::default();
    }

    fn confirm_account(&mut self, account: Account) -> Result<()> {
        self.approve(&format!(
            "Use account {} on network {} fork {}?",
            public_address(account)?,
            account.net.network_id(),
            account.net.fork_id(),
        ))
    }
}

#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The standalone wallet fixture uses a terminal double"
)]
impl ConsoleTerminal {
    fn read_secret(&mut self, prompt: &str, budget: usize) -> Result<&str> {
        let line = self.read(prompt, budget)?;
        std::str::from_utf8(&line.0).map_err(|_| Error::Cancelled)?;
        self.input = line;
        std::str::from_utf8(&self.input.0).map_err(|_| Error::Cancelled)
    }

    pub(super) fn hold_unlock(
        &mut self,
        primary: &mut UnlockedPrimary<'_, impl Fn() -> Instant>,
    ) -> Result<()> {
        self.clear_secret();
        self.discard_early_input()?;
        self.warn("Wallet unlocked for this terminal interaction. Press Enter to lock it.")?;
        loop {
            self.check_foreground()?;
            if let Err(Error::Expired) = primary.live_key() {
                break;
            }
            let remaining = primary.deadline.saturating_duration_since((primary.now)());
            if !self.unlock_input_ready(remaining.min(Duration::from_secs(1)))? {
                continue;
            }
            let mut byte = [0];
            let read = self.tty.read(&mut byte).map_err(Error::native_io)?;
            let entered = matches!(byte[0], b'\r' | b'\n');
            let cancelled = matches!(byte[0], 3 | 4 | 27);
            erase(&mut byte[0]);
            if read == 0 || cancelled {
                return Err(Error::Cancelled);
            }
            if entered {
                break;
            }
        }
        primary.key = None;
        Ok(())
    }

    fn unlock_input_ready(&self, timeout: Duration) -> Result<bool> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        // Darwin's poll reports POLLNVAL for the /dev/tty alias. Use select
        // on the same verified terminal descriptor wherever its fd set fits.
        #[cfg(target_vendor = "apple")]
        {
            use std::os::fd::{AsFd, AsRawFd};

            use nix::sys::{
                select::{FD_SETSIZE, FdSet, select},
                time::{TimeVal, TimeValLike},
            };

            let fd = self.tty.as_raw_fd();
            if (fd as usize) < FD_SETSIZE {
                let mut readable = FdSet::new();
                readable.insert(self.tty.as_fd());
                let micros = i64::try_from(timeout.as_micros()).map_err(|_| Error::Duration)?;
                let mut timeout = TimeVal::microseconds(micros);
                return match select(fd + 1, &mut readable, None, None, &mut timeout) {
                    Ok(ready) => Ok(ready > 0),
                    Err(nix::errno::Errno::EINTR) => Ok(false),
                    Err(_) => Err(Error::Cancelled),
                };
            }
        }

        let timeout = Timespec::try_from(timeout).map_err(|_| Error::Duration)?;
        let mut fd = [PollFd::new(&self.tty, PollFlags::IN)];
        match poll(&mut fd, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => Ok(false),
            Ok(_) if fd[0].revents().contains(PollFlags::IN) => Ok(true),
            _ => Err(Error::Cancelled),
        }
    }
}

#[allow(
    dead_code,
    reason = "The standalone wallet fixture uses a terminal double"
)]
pub(super) fn public_address(account: Account) -> Result<String> {
    let network = nacre_codec::Network::from_id(account.net.network_id()).ok_or(Error::WrongNet)?;
    nacre_codec::AccountId(account.id)
        .to_address(network)
        .map_err(|_| Error::InvalidDescriptor)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn foreground(fd: std::os::fd::RawFd) -> bool {
    use nix::libc;

    // SAFETY: Both functions take integer process/descriptor identifiers.
    unsafe {
        let session = libc::tcgetsid(fd);
        session > 0 && session == libc::getsid(0) && libc::tcgetpgrp(fd) == libc::getpgrp()
    }
}

#[cfg(unix)]
struct TerminalMode {
    fd: std::os::fd::RawFd,
    original: nix::libc::termios,
    restore: bool,
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl TerminalMode {
    fn private(fd: std::os::fd::RawFd) -> Result<Self> {
        if !foreground(fd) {
            return Err(Error::Cancelled);
        }
        Self::protect(fd)
    }

    fn protect(fd: std::os::fd::RawFd) -> Result<Self> {
        use nix::libc;
        let mut original = std::mem::MaybeUninit::uninit();
        // SAFETY: tcgetattr initializes the termios on success. The
        // changed settings are kept in a guard tied to this open terminal.
        unsafe {
            if libc::tcgetattr(fd, original.as_mut_ptr()) != 0 {
                return Err(Error::Io);
            }
            let original = original.assume_init();
            let mut private = original;
            libc::cfmakeraw(&mut private);
            private.c_oflag = original.c_oflag;
            if libc::tcsetattr(fd, libc::TCSAFLUSH, &private) != 0 {
                return Err(Error::Io);
            }
            Ok(Self {
                fd,
                original,
                restore: true,
            })
        }
    }

    fn restore(&mut self) -> Result<()> {
        use nix::libc;
        // A terminal taken out of the foreground must still regain its
        // original mode. Block SIGTTOU only on this thread while restoring.
        // SAFETY: the saved settings came from this still-open terminal.
        // Both signal masks are initialized by libc before they are read.
        unsafe {
            let mut mask = std::mem::MaybeUninit::uninit();
            let mut saved = std::mem::MaybeUninit::uninit();
            if libc::sigemptyset(mask.as_mut_ptr()) != 0
                || libc::sigaddset(mask.as_mut_ptr(), libc::SIGTTOU) != 0
                || libc::pthread_sigmask(libc::SIG_BLOCK, mask.as_ptr(), saved.as_mut_ptr()) != 0
            {
                return Err(Error::Io);
            }
            let status = libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.original);
            if libc::pthread_sigmask(libc::SIG_SETMASK, saved.as_ptr(), std::ptr::null_mut()) != 0
                || status != 0
            {
                return Err(Error::Io);
            }
        }
        self.restore = false;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for TerminalMode {
    fn drop(&mut self) {
        if self.restore {
            let _ = self.restore();
        }
    }
}

#[cfg(windows)]
pub(super) struct ConsoleTerminal {
    input: Option<PrivateLine>,
    console: PrivateConsole,
    output: std::fs::File,
    max_input_bytes: usize,
    deadline: Instant,
    cancel: &'static Cancellation,
}

#[cfg(windows)]
impl ConsoleTerminal {
    pub(super) fn open(
        max_input_bytes: usize,
        deadline: Instant,
        cancel: Option<&'static Cancellation>,
    ) -> Result<Self> {
        let console = PrivateConsole::open_for_approval().map_err(windows_io)?;
        Self::with_console(console, max_input_bytes, deadline, cancel)
    }

    fn read(&mut self, prompt: &str, max_bytes: usize) -> Result<PrivateLine> {
        self.discard_early_input()?;
        let input = self.console.begin_input().map_err(windows_io)?;
        input.write_prompt(prompt).map_err(windows_io)?;
        input
            .read_line(max_bytes, self.deadline, Some(self.cancel))
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::Interrupted => Error::Cancelled,
                std::io::ErrorKind::TimedOut => Error::Expired,
                _ => windows_io(error),
            })
    }
}

/// A human interaction on the private console: the Windows counterpart of
/// the Unix `/dev/tty` terminal. Input is never echoed; each reply is read
/// within the caller's memory budget and ends the line on the console.
#[cfg(windows)]
#[allow(
    dead_code,
    reason = "The standalone wallet fixture uses a terminal double"
)]
impl ConsoleTerminal {
    /// Open the private console for the CLI. As on Unix, the input budget is
    /// zero until [`Self::reserve_input_memory`], and the interaction has no
    /// deadline of its own beyond [`INTERACTION`].
    pub(super) fn open_interactive() -> Result<Self> {
        use std::io::IsTerminal;

        let refused = |error: std::io::Error| Error::TerminalOpen {
            code: error.raw_os_error(),
            kind: error.kind(),
        };
        if !std::io::stdin().is_terminal() {
            return Err(refused(std::io::ErrorKind::NotConnected.into()));
        }
        let deadline = Instant::now()
            .checked_add(INTERACTION)
            .ok_or(Error::Duration)?;
        let console = PrivateConsole::open_for_approval().map_err(refused)?;
        Self::with_console(console, 0, deadline, None)
    }

    pub(super) fn reserve_input_memory(&mut self, memory_bytes: usize) -> usize {
        self.max_input_bytes = memory_bytes.saturating_sub(KDF_MEMORY) / 2;
        memory_bytes - self.max_input_bytes
    }

    /// Allow the typed `yes` of a plain confirmation that derives no key, so
    /// it needs no memory reserved for password derivation.
    pub(super) fn reserve_confirmation(&mut self) {
        self.max_input_bytes = self.max_input_bytes.max(CONFIRMATION_BYTES);
    }

    pub(super) fn approve(&mut self, text: &str) -> Result<()> {
        let mut prompt = text.to_owned();
        prompt.push_str("\nType yes to confirm. ");
        let answer = self.reply(&prompt, self.max_input_bytes.min(b"yes".len() * 3))?;
        if answer.as_str() == "yes" {
            Ok(())
        } else {
            Err(Error::Cancelled)
        }
    }

    /// Show a review and return the line typed in reply, up to `max` bytes.
    /// The caller compares it with the exact value it requires.
    pub(super) fn confirm_typed(&mut self, text: &str, max: usize) -> Result<String> {
        let prompt = format!("{text}\nType the full value to confirm. ");
        let answer = self.reply(&prompt, self.max_input_bytes.min(max))?;
        Ok(answer.as_str().to_owned())
    }

    /// The interaction still owns its console: the operator has not
    /// cancelled it (Ctrl+C, Ctrl+Break, close) and the process is still
    /// attached to the console it opened. Windows has no background process
    /// group, so this is the counterpart of the Unix foreground check.
    pub(super) fn check_foreground(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(Error::Expired);
        }
        if cancellation_requested(self.cancel).unwrap_or(true)
            || self.console.check_attached().is_err()
        {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Keep an unlocked primary for this interaction until Enter, a
    /// cancellation or its deadline. The key is dropped on every path.
    pub(super) fn hold_unlock(
        &mut self,
        primary: &mut UnlockedPrimary<'_, impl Fn() -> Instant>,
    ) -> Result<()> {
        // Up to one line of ignored input between polls.
        const HOLD_LINE_BYTES: usize = 256;

        self.clear_secret();
        let result = (|| {
            self.warn("Wallet unlocked for this terminal interaction. Press Enter to lock it.")?;
            loop {
                self.check_foreground()?;
                if let Err(Error::Expired) = primary.live_key() {
                    return Ok(());
                }
                let remaining = primary.deadline.saturating_duration_since((primary.now)());
                let poll = Instant::now()
                    .checked_add(remaining.min(Duration::from_secs(1)))
                    .ok_or(Error::Duration)?;
                let input = self.console.begin_input().map_err(windows_io)?;
                match input.read_line(HOLD_LINE_BYTES, poll, Some(self.cancel)) {
                    // A control character that cancels on Unix cancels here.
                    Ok(line) if line.as_str().contains(['\u{3}', '\u{4}', '\u{1b}']) => {
                        return Err(Error::Cancelled);
                    }
                    Ok(_) => return Ok(()),
                    Err(error) => match error.kind() {
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::InvalidData => {}
                        std::io::ErrorKind::Interrupted => return Err(Error::Cancelled),
                        _ => return Err(windows_io(error)),
                    },
                }
            }
        })();
        primary.key = None;
        result
    }

    fn with_console(
        mut console: PrivateConsole,
        max_input_bytes: usize,
        deadline: Instant,
        cancel: Option<&'static Cancellation>,
    ) -> Result<Self> {
        use std::{io::IsTerminal, os::windows::fs::OpenOptionsExt};

        // CONOUT$ is an independent, noninheritable device handle. The
        // English BIP39 phrase is ASCII, so write its borrowed bytes directly.
        // The public UTF-16 prompt API would allocate an extra copy.
        const CONSOLE_SHARE_READ_WRITE: u32 = 3;
        let output = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(CONSOLE_SHARE_READ_WRITE)
            .open("CONOUT$")
            .map_err(windows_io)?;
        if !output.is_terminal() {
            return Err(Error::Io);
        }
        let cancel = match cancel {
            Some(cancel) => cancel,
            None => install_console_cancel().map_err(windows_io)?,
        };
        console.protect_interaction().map_err(windows_io)?;
        Ok(Self {
            console,
            output,
            input: None,
            max_input_bytes,
            deadline,
            cancel,
        })
    }

    /// Read one public reply and end its line. As on Unix, a reply over its
    /// budget or one that is not text is a refusal, never a partial value.
    fn reply(&mut self, prompt: &str, max_bytes: usize) -> Result<PrivateLine> {
        self.clear_secret();
        let line = self.read(prompt, max_bytes);
        self.end_line()?;
        line.map_err(|error| match error {
            Error::Io | Error::Memory => Error::Cancelled,
            other => other,
        })
    }

    fn read_secret(&mut self, prompt: &str, max_bytes: usize) -> Result<&str> {
        self.input = None;
        let line = self.read(prompt, max_bytes);
        self.end_line()?;
        let line = line.map_err(|error| match error {
            Error::Io | Error::Memory => Error::Cancelled,
            other => other,
        })?;
        Ok(self.input.insert(line).as_str())
    }

    fn end_line(&mut self) -> Result<()> {
        self.console.write_prompt("\r\n").map_err(windows_io)
    }
}

#[cfg(windows)]
impl ConsoleTerminal {
    pub(super) fn discard_early_input(&mut self) -> Result<()> {
        self.check_foreground()?;
        self.console
            .discard_early_input()
            .map_err(|_| Error::Cancelled)
    }
}

const INTERACTION: Duration = Duration::from_secs(24 * 60 * 60);

impl ConsoleTerminal {
    #[allow(dead_code, reason = "Standalone custody tests omit local enrollment")]
    pub(super) fn shorten_interaction(&mut self, remaining: Duration) {
        if let Some(deadline) = Instant::now().checked_add(remaining) {
            self.deadline = self.deadline.min(deadline);
        }
    }
}

#[cfg(windows)]
impl PrivateTerminal for ConsoleTerminal {
    fn show_recovery_phrase(&mut self, phrase: &str) -> Result<()> {
        use std::io::Write;

        self.input = None;
        if !phrase.is_ascii() {
            return Err(Error::Crypto);
        }
        self.output
            .write_all(phrase.as_bytes())
            .map_err(windows_io)?;
        self.output.write_all(b"\r\n").map_err(windows_io)
    }

    fn secret(&mut self, prompt: Prompt) -> Result<&str> {
        self.input = None;
        let label = match prompt {
            Prompt::KeystorePassword => "Keystore password: ",
            Prompt::RecoveryPassphrase => "Recovery passphrase: ",
        };
        let line = self.read(label, self.max_input_bytes)?;
        Ok(self.input.insert(line).as_str())
    }

    fn required_passphrase(&mut self) -> Result<&str> {
        let mut prompt =
            "This wallet has a recovery passphrase. Enter it now. Do not enter recovery words. ";
        loop {
            if !self.read_secret(prompt, self.max_input_bytes)?.is_empty() {
                break;
            }
            prompt = "Passphrase required. Enter it or cancel. ";
        }
        Ok(self.input.as_ref().ok_or(Error::Cancelled)?.as_str())
    }

    fn recovery_phrase(&mut self) -> Result<&str> {
        self.read_secret("Recovery phrase: ", self.max_input_bytes.min(24 * 9 * 4))
    }

    fn warn(&mut self, message: &str) -> Result<()> {
        self.check_foreground()?;
        self.console
            .write_prompt(&format!("{message}\r\n"))
            .map_err(Error::native_io)
    }

    fn repeat_password(&mut self) -> Result<&str> {
        self.read_secret("Repeat keystore password: ", self.max_input_bytes)
    }

    fn clear_secret(&mut self) {
        self.input = None;
    }

    fn cancellation(&self) -> impl Fn() -> bool + 'static {
        let cancel = self.cancel;
        move || cancellation_requested(cancel).unwrap_or(true)
    }

    fn confirm_account(&mut self, account: Account) -> Result<()> {
        use std::fmt::Write;

        self.input = None;
        let mut prompt = format!(
            "Use account {}:{} ",
            account.net.network_id(),
            account.net.fork_id()
        );
        for byte in account.id {
            write!(&mut prompt, "{byte:02x}").expect("writing to a String");
        }
        prompt.push_str("? [y/N] ");
        if self.read(&prompt, self.max_input_bytes)?.as_str() == "y" {
            Ok(())
        } else {
            Err(Error::Cancelled)
        }
    }
}

#[cfg_attr(unix, derive(Clone, Copy))]
pub(super) struct Available {
    pub(super) memory_bytes: usize,
    pub(super) disk_bytes: usize,
    pub(super) disk_inodes: u64,
    pub(super) work: u64,
    // Keep recovery credit with the allowance that paid for the intent.
    #[cfg(windows)]
    pub(super) recovery: Vec<PendingReceipt>,
}

#[cfg(windows)]
pub(super) struct PendingReceipt {
    parent: FileIdentity,
    workspace: Name,
    receipt: RecoveryReceipt,
}

impl Available {
    /// A read of public custody state, which charges no work or storage.
    #[cfg(windows)]
    pub(super) fn unmetered() -> Self {
        Self {
            memory_bytes: usize::MAX,
            disk_bytes: usize::MAX,
            disk_inodes: u64::MAX,
            work: u64::MAX,
            recovery: Vec::new(),
        }
    }

    pub(super) fn check_memory(&self, file_len: usize) -> Result<()> {
        self.check_input_memory(file_len, 0)
    }

    pub(super) fn check_input_memory(&self, file_len: usize, input_len: usize) -> Result<()> {
        // Cover the KDF scratch, file-sized buffers and both guarded
        // normalization buffers. The terminal retains ownership of its input.
        let normalization = RecoverySeed::passphrase_memory(input_len).ok_or(Error::Memory)?;
        let need = file_len
            .checked_mul(3)
            .and_then(|bytes| bytes.checked_add(KDF_MEMORY))
            .and_then(|bytes| bytes.checked_add(normalization))
            .ok_or(Error::Memory)?;
        if self.memory_bytes < need {
            return Err(Error::Memory);
        }
        Ok(())
    }

    fn charge(&mut self, units: u64) -> Result<()> {
        self.work = self.work.checked_sub(units).ok_or(Error::Work)?;
        Ok(())
    }

    #[cfg(all(test, unix))]
    fn check_save(&self, directory: &File, file_len: usize) -> Result<usize> {
        self.check_save_files(directory, file_len, None)
    }

    #[cfg(unix)]
    fn check_save_files(
        &self,
        directory: &File,
        file_len: usize,
        index_len: Option<usize>,
    ) -> Result<usize> {
        self.check_memory(file_len)?;
        let disk = save_io(SaveStep::Measure, || Ok(rustix::fs::fstatvfs(directory)?))?;
        let block_size = if disk.f_frsize == 0 {
            disk.f_bsize
        } else {
            disk.f_frsize
        };
        let free_inodes = (disk.f_files != 0).then_some(disk.f_favail);
        if let Some(index_len) = index_len {
            self.check_storage_files(file_len, index_len, block_size, disk.f_bavail, free_inodes)
        } else {
            self.check_storage(file_len, block_size, disk.f_bavail, free_inodes)
        }
    }

    #[cfg(unix)]
    pub(super) fn check_storage(
        &self,
        file_len: usize,
        block_size: u64,
        free_blocks: u64,
        free_inodes: Option<u64>,
    ) -> Result<usize> {
        self.check_storage_files(file_len, 0, block_size, free_blocks, free_inodes)
    }

    #[cfg(unix)]
    fn check_storage_files(
        &self,
        file_len: usize,
        index_len: usize,
        block_size: u64,
        free_blocks: u64,
        free_inodes: Option<u64>,
    ) -> Result<usize> {
        let block_size = u128::from(block_size);
        if block_size == 0 {
            return Err(Error::Disk);
        }
        let blocks =
            (file_len as u128).div_ceil(block_size) + (index_len as u128).div_ceil(block_size);
        let bytes = usize::try_from(blocks * block_size).map_err(|_| Error::Disk)?;
        // Both staging files coexist. Keep a free volume block for directory growth.
        let inodes = 1 + u64::from(index_len != 0);
        if self.disk_bytes < bytes
            || self.disk_inodes < inodes
            || blocks >= u128::from(free_blocks)
            || free_inodes.is_some_and(|free| free < inodes)
        {
            return Err(Error::Disk);
        }
        Ok(bytes)
    }

    #[cfg(windows)]
    fn storage_allowance(&self) -> StorageAllowance {
        StorageAllowance {
            bytes: self.disk_bytes as u64,
            entries: self.disk_inodes,
        }
    }

    #[cfg(windows)]
    fn debit_storage(&mut self, charge: StorageCharge) -> Result<()> {
        self.storage_allowance().check(charge).map_err(windows_io)?;
        self.disk_bytes -= (charge.allocation_units * charge.allocation_unit.get()) as usize;
        self.disk_inodes -= charge.entries;
        Ok(())
    }
}

fn checkpoint(cancelled: &impl Fn() -> bool) -> Result<()> {
    if cancelled() {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

pub(super) fn file_size(payload: usize) -> Result<usize> {
    keystore::file_size(payload).map_err(Error::from)
}

fn count_size(number: usize) -> usize {
    ((usize::BITS - number.leading_zeros()).div_ceil(7)).max(1) as usize
}

pub(super) fn next_account_index(high_water: Option<u32>, unused: u32) -> Result<u32> {
    if unused >= GAP_LIMIT {
        return Err(Error::Gap);
    }
    high_water.map_or(Ok(0), |index| {
        index.checked_add(1).ok_or(Error::IndexExhausted)
    })
}

pub(super) fn create(
    path: &Path,
    net: Net,
    label: &str,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<Account> {
    let label = initial_label(label)?;
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = private_file(parent, true)?;
        let name = path.file_name().ok_or(Error::Io)?;
        let target = CreateTarget {
            directory: &directory,
            name,
            parent_path: Some(parent),
        };
        create_inner(target, net, label, available, terminal)
    }
    #[cfg(windows)]
    create_inner(WindowsWallet::open(path)?, net, label, available, terminal)
}

/// The new keystore `name` in the opened private custody directory.
#[cfg(windows)]
#[allow(dead_code, reason = "The standalone wallet fixture uses a path")]
pub(super) fn create_at(
    directory: &CustodyDir,
    name: &std::ffi::OsStr,
    net: Net,
    label: &str,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<Account> {
    let label = initial_label(label)?;
    let name = name.to_str().ok_or(Error::Io)?;
    let location = WindowsWallet::in_directory(directory.clone(), name)?;
    create_inner(location, net, label, available, terminal)
}

#[cfg(unix)]
#[allow(dead_code, reason = "The standalone wallet fixture uses a path")]
pub(super) fn create_at(
    directory: &File,
    name: &std::ffi::OsStr,
    net: Net,
    label: &str,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<Account> {
    let label = initial_label(label)?;
    check_private(directory, true)?;
    if Path::new(name).file_name() != Some(name) {
        return Err(Error::Io);
    }
    let target = CreateTarget {
        directory,
        name,
        parent_path: None,
    };
    create_inner(target, net, label, available, terminal)
}

/// The caller takes the account's network from the authenticated network
/// definition.
fn initial_label(label: &str) -> Result<Label> {
    if label.len() > MAX_LABEL {
        return Err(Error::InvalidDescriptor);
    }
    Ok(Label::new(label.into())?)
}

#[cfg(unix)]
struct CreateTarget<'a> {
    directory: &'a File,
    name: &'a std::ffi::OsStr,
    parent_path: Option<&'a Path>,
}

#[cfg(unix)]
impl CreateTarget<'_> {
    fn check(&self) -> Result<()> {
        if let Some(path) = self.parent_path {
            // The path-based API promises publication at the supplied
            // spelling. A moved or substituted parent requires a retry.
            let current = private_file(path, true)?
                .metadata()
                .map_err(|_| Error::Io)?;
            let pinned = self.directory.metadata().map_err(|_| Error::Io)?;
            if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino()) {
                return Err(Error::Io);
            }
        }
        match rustix::fs::statat(
            self.directory,
            self.name,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => Err(Error::AccountExists),
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(_) => Err(Error::Io),
        }
    }
}

/// The custody directory's writer lock, on its own open file description.
#[cfg(unix)]
pub(super) struct CustodyLock(File);

#[cfg(unix)]
impl Drop for CustodyLock {
    fn drop(&mut self) {
        // A child forked while the lock is held shares this open file
        // description until its exec. Unlock before closing our descriptor,
        // so the lock ends with this guard (spec 12 §2).
        let unlock = || rustix::fs::flock(&self.0, FlockOperation::Unlock);
        while unlock() == Err(rustix::io::Errno::INTR) {}
    }
}

#[cfg(unix)]
pub(super) fn lock_writer(directory: &File) -> Result<CustodyLock> {
    // The returned file description owns the lock independently of the caller.
    let writer = File::from(
        rustix::fs::openat(
            directory,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| Error::native_io(error.into()))?,
    );
    rustix::fs::flock(&writer, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
        match error {
            rustix::io::Errno::WOULDBLOCK => Error::Busy,
            _ => Error::native_io(error.into()),
        }
    })?;
    Ok(CustodyLock(writer))
}

fn create_inner(
    #[cfg(unix)] target: CreateTarget<'_>,
    #[cfg(windows)] location: WindowsWallet,
    net: Net,
    label: Label,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<Account> {
    let payload_len = initial_payload_size(&label);
    let file_len = file_size(payload_len)?;
    let cancelled = terminal.cancellation();
    #[cfg(unix)]
    let directory = target.directory;
    #[cfg(unix)]
    let _writer = {
        let writer = lock_writer(directory)?;
        target.check()?;
        available.check_save_files(
            directory,
            file_len,
            (target.name == public::WALLET_FILE).then(|| public::initial_index_size(&label)),
        )?;
        writer
    };
    #[cfg(windows)]
    let indexed = location.target.to_os_string() == public::WALLET_FILE;
    #[cfg(windows)]
    let writer = {
        let writer = location.writer()?;
        checkpoint(&cancelled)?;
        available.check_memory(file_len)?;
        let has_journal = location.has_journal()?;
        if has_journal {
            location.journal(available, &mut |_| Ok(()))?;
        }
        location.require_absent()?;
        writer.check_create_storage(
            file_len,
            indexed.then(|| public::initial_index_size(&label)),
            available,
            has_journal,
        )?;
        writer
    };
    checkpoint(&cancelled)?;
    let index = next_account_index(None, 0)?;

    let result = RecoverySeed::with_new_phrase(|entropy, phrase, payload| {
        payload
            .try_reserve_exact(payload_len)
            .map_err(|_| Error::Memory)?;
        let passphrase = terminal.secret(Prompt::RecoveryPassphrase)?;
        let needs_passphrase = !passphrase.is_empty();
        let public = primary(
            recovery_seed(entropy, passphrase, file_len, available, &cancelled)?,
            index,
            available,
        )?;
        let initial = AuthRule::Single(Box::new(public.clone())).encode_to_vec();
        let account = Account {
            net,
            id: h(HashContext::Account, &initial),
        };
        checkpoint(&cancelled)?;
        terminal.show_recovery_phrase(phrase)?;
        terminal.confirm_account(account)?;
        if needs_passphrase {
            let again = terminal.secret(Prompt::RecoveryPassphrase)?;
            if again.is_empty() {
                return Err(Error::PassphraseRequired);
            }
            if primary(
                recovery_seed(entropy, again, file_len, available, &cancelled)?,
                index,
                available,
            )? != public
            {
                return Err(Error::WrongAccount);
            }
        }
        let password = password(terminal)?;
        encode_initial(
            payload,
            entropy,
            needs_passphrase,
            index,
            account,
            &label,
            &initial,
        );
        #[cfg(unix)]
        {
            target.check()?;
            let accounts = (target.name == public::WALLET_FILE)
                .then(|| {
                    public::account_bytes(&[public::PublicAccount {
                        net,
                        id: account.id,
                        label: label.as_str().into(),
                        watch_only: false,
                    }])
                })
                .transpose()?;
            let reserved = available.check_save_files(
                directory,
                file_len,
                accounts
                    .as_ref()
                    .map(|bytes| bytes.len() + public::INDEX_OVERHEAD),
            )?;
            checkpoint(&cancelled)?;
            let ciphertext = keystore::encrypt_with(password, payload, |work| {
                checkpoint(&cancelled)?;
                available.charge(keystore_work(work, password.len()))
            })?;
            let staged = StagedWallet::write(directory, &ciphertext)?;
            let index = accounts
                .map(|accounts| public::stage_index(directory, &ciphertext, accounts))
                .transpose()?;
            let allocated = staged.check_allocation(index.as_ref(), reserved)?;
            checkpoint(&cancelled)?;
            target.check()?;
            publish_wallet_index(index, available)?;
            staged.publish(target.name)?;
            available.disk_bytes -= allocated;
            available.disk_inodes -= 1;
            staged.finish()?;
        }
        // As on Unix, the default keystore name publishes its public
        // account index first, charged to the caller; the keystore save
        // then makes it current.
        #[cfg(windows)]
        {
            checkpoint(&cancelled)?;
            let ciphertext = keystore::encrypt_with(password, payload, |work| {
                checkpoint(&cancelled)?;
                available.charge(keystore_work(work, password.len()))
            })?;
            if indexed {
                let created = public::PublicAccount {
                    net,
                    id: account.id,
                    label: label.as_str().into(),
                    watch_only: false,
                };
                public::publish_next_index(
                    &location.directory,
                    None,
                    &ciphertext,
                    &[created],
                    available,
                )?;
            }
            writer.save_ciphertext(
                &ciphertext,
                available,
                &cancelled,
                Save::Create,
                &mut |_| Ok(()),
            )?;
        }
        Ok(account)
    });
    terminal.clear_secret();
    result?
}

/// The network of the authenticated definition installed in the home that
/// holds the wallet, and whether that definition is the founding catalog.
/// The home's definition reader supplies it; an account's own network ID
/// is no such evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct InstalledNet {
    network: u32,
    founding: bool,
}

impl InstalledNet {
    pub(super) fn new(network: u32, founding: bool) -> Self {
        Self { network, founding }
    }
}

/// Signing takes the network of the installed definition. A private network
/// (ID 4 and above) signs under its definition. The production network 1
/// signs only under the authenticated founding definition, and IDs 2 and 3
/// never do. Account creation, backups, restores and public reads take the
/// network of the authenticated definition and need no such check.
fn require_signing_net(net: Net, installed: InstalledNet) -> Result<()> {
    let id = net.network_id();
    let signing = id >= 4 || (id == 1 && installed.founding);
    if id != installed.network || !signing {
        return Err(Error::WrongNet);
    }
    Ok(())
}

#[cfg(unix)]
struct StagedWallet<'a> {
    directory: &'a File,
    name: String,
    metadata: fs::Metadata,
    linked: bool,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaveStep {
    Measure,
    Create,
    Write,
    FileSync,
    DirectorySync,
}

#[cfg(all(test, unix))]
thread_local! {
    static SAVE_FAILURE: std::cell::Cell<Option<SaveStep>> = const { std::cell::Cell::new(None) };
}

#[cfg(unix)]
fn save_io<T>(step: SaveStep, run: impl FnOnce() -> std::io::Result<T>) -> Result<T> {
    let result = || {
        #[cfg(test)]
        if SAVE_FAILURE.get() == Some(step) {
            return Err(rustix::io::Errno::NOSPC.into());
        }
        let _ = step;
        run()
    };
    result().map_err(Error::native_io)
}

#[cfg(all(test, unix))]
#[test]
fn save_steps_keep_the_native_storage_shortage() {
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let path = std::env::temp_dir().join(format!(
        "nacre-wallet-save-{:016x}",
        getrandom::u64().unwrap()
    ));
    fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let directory = File::open(&scratch.0).unwrap();
    let available = Available {
        memory_bytes: usize::MAX,
        disk_bytes: usize::MAX,
        disk_inodes: u64::MAX,
        work: u64::MAX,
    };
    for step in [
        SaveStep::Measure,
        SaveStep::Create,
        SaveStep::Write,
        SaveStep::FileSync,
        SaveStep::DirectorySync,
    ] {
        SAVE_FAILURE.set(Some(step));
        let result = match step {
            SaveStep::Measure => available.check_save(&directory, 4).map(|_| ()),
            _ => StagedWallet::write(&directory, b"test").and_then(StagedWallet::finish),
        };
        SAVE_FAILURE.set(None);
        assert_eq!(
            result,
            Err(Error::NativeIo {
                code: Some(rustix::io::Errno::NOSPC.raw_os_error()),
                kind: std::io::ErrorKind::StorageFull,
            }),
            "{step:?}"
        );
        assert!(fs::read_dir(&scratch.0).unwrap().next().is_none());
    }
}

#[cfg(unix)]
impl<'a> StagedWallet<'a> {
    fn write(directory: &'a File, ciphertext: &[u8]) -> Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| Error::Crypto)?;
        let name = format!(".nacre-keystore-{:032x}.tmp", u128::from_le_bytes(random));
        let mode = Mode::RUSR | Mode::WUSR;
        let fd = save_io(SaveStep::Create, || {
            Ok(rustix::fs::openat(
                directory,
                name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                mode,
            )?)
        })?;
        let mut file = File::from(fd);
        let written = (|| {
            rustix::fs::fchmod(&file, mode).map_err(|error| Error::native_io(error.into()))?;
            save_io(SaveStep::Write, || file.write_all(ciphertext))?;
            save_io(SaveStep::FileSync, || file.sync_all())?;
            file.metadata().map_err(Error::native_io)
        })();
        match written {
            Ok(metadata) => Ok(Self {
                directory,
                name,
                metadata,
                linked: true,
            }),
            Err(error) => {
                let _ =
                    rustix::fs::unlinkat(directory, name.as_str(), rustix::fs::AtFlags::empty());
                Err(error)
            }
        }
    }

    fn allocated(&self) -> Result<usize> {
        usize::try_from(u128::from(self.metadata.blocks()) * 512).map_err(|_| Error::Disk)
    }

    fn check_allocation(
        &self,
        index: Option<&(Self, &str, bool)>,
        reserved: usize,
    ) -> Result<usize> {
        let allocated = self.allocated()?;
        let index = index.map_or(Ok(0), |(staged, _, _)| staged.allocated())?;
        if allocated.checked_add(index).ok_or(Error::Disk)? > reserved {
            return Err(Error::Disk);
        }
        Ok(allocated)
    }

    fn publish(&self, name: &std::ffi::OsStr) -> Result<()> {
        rustix::fs::linkat(
            self.directory,
            self.name.as_str(),
            self.directory,
            name,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(|error| match error {
            rustix::io::Errno::EXIST => Error::AccountExists,
            _ => Error::native_io(error.into()),
        })
    }

    fn finish(mut self) -> Result<()> {
        let removed = self.unlink();
        save_io(SaveStep::DirectorySync, || self.directory.sync_all())?;
        removed
    }

    fn unlink(&mut self) -> Result<()> {
        rustix::fs::unlinkat(
            self.directory,
            self.name.as_str(),
            rustix::fs::AtFlags::empty(),
        )
        .map_err(|error| Error::native_io(error.into()))?;
        self.linked = false;
        Ok(())
    }
}

#[cfg(unix)]
fn publish_wallet_index(
    index: Option<(StagedWallet<'_>, &str, bool)>,
    available: &mut Available,
) -> Result<()> {
    if let Some((mut staged, name, new)) = index {
        let allocated = staged.allocated()?;
        rustix::fs::renameat(
            staged.directory,
            staged.name.as_str(),
            staged.directory,
            name,
        )
        .map_err(|error| Error::native_io(error.into()))?;
        staged.linked = false;
        available.disk_bytes -= allocated;
        available.disk_inodes -= u64::from(new);
        save_io(SaveStep::DirectorySync, || staged.directory.sync_all())?;
    }
    Ok(())
}

#[cfg(unix)]
impl Drop for StagedWallet<'_> {
    fn drop(&mut self) {
        if self.linked {
            let _ = self.unlink();
        }
    }
}

#[cfg(unix)]
fn private_file(path: &Path, directory: bool) -> Result<File> {
    let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    let file = File::from(rustix::fs::open(path, flags, Mode::empty()).map_err(|_| Error::Io)?);
    check_private(&file, directory)?;
    Ok(file)
}

#[cfg(unix)]
fn check_private(file: &File, directory: bool) -> Result<()> {
    let metadata = file.metadata().map_err(|_| Error::Io)?;
    let private = if directory {
        metadata.is_dir() && metadata.mode() & 0o077 == 0
    } else {
        metadata.is_file() && metadata.mode() & 0o777 == 0o600
    };
    if !private || metadata.uid() != nix::unistd::geteuid().as_raw() {
        return Err(Error::Io);
    }
    Ok(())
}

#[cfg(windows)]
const WALLET_LEASE: &str = ".nacre-wallet-lease";
/// Serializes custody index and watch-list writers, as the Unix directory
/// lock does. It is separate from the keystore's own writer lease, which a
/// custody reader takes to replay a pending keystore intent.
#[cfg(windows)]
const CUSTODY_LEASE: &str = ".nacre-custody-lease";
/// The persistent entry of a directory's shared publication writer lease.
#[cfg(windows)]
const PUBLISH_LEASE: &str = ".publish-lease";

#[cfg(windows)]
#[allow(
    dead_code,
    reason = "The standalone Windows wallet test drives the keystore only"
)]
pub(super) fn lock_writer(directory: &Directory) -> Result<Lease> {
    let name = Name::text(CUSTODY_LEASE).map_err(windows_io)?;
    Lease::try_acquire(directory, &name, LeaseMode::Exclusive)
        .map_err(windows_io)?
        .ok_or(Error::Busy)
}
#[cfg(windows)]
const JOURNAL_PREFIX: &str = ".nacre-wallet-redo-";

#[cfg(windows)]
pub(super) enum Save {
    Create,
    Replace,
}

#[cfg(windows)]
pub(super) struct WindowsWallet {
    directory: Directory,
    target: Name,
    workspace: Name,
}

#[cfg(windows)]
impl WindowsWallet {
    pub(super) fn open(path: &Path) -> Result<Self> {
        use std::{
            ffi::OsString,
            os::windows::ffi::{OsStrExt, OsStringExt},
            path::PathBuf,
        };

        // Split the native spelling before Path can elide a dot component.
        let native: Vec<_> = path
            .as_os_str()
            .encode_wide()
            .map(|unit| {
                if unit == u16::from(b'/') {
                    u16::from(b'\\')
                } else {
                    unit
                }
            })
            .collect();
        let separator = u16::from(b'\\');
        if native.starts_with(&[separator, separator]) {
            return Err(Error::Io);
        }
        let split = native
            .iter()
            .rposition(|&unit| unit == separator)
            .map_or(0, |i| i + 1);
        let (parent, name) = native.split_at(split);
        let name = OsString::from_wide(name);
        Self::check_target(&name)?;
        let parent_path = PathBuf::from(OsString::from_wide(parent));
        let parent_path = if parent_path.is_absolute() {
            parent_path
        } else {
            if parent_path.has_root() {
                return Err(Error::Io);
            }
            if !parent.is_empty() {
                for component in parent[..parent.len() - 1].split(|&unit| unit == separator) {
                    Name::native(&OsString::from_wide(component)).map_err(windows_io)?;
                }
            }
            std::env::current_dir()
                .map_err(windows_io)?
                .join(parent_path)
        };
        let directory = Directory::open_private(&parent_path).map_err(windows_io)?;
        Self::at(directory, &name)
    }

    /// The keystore `name` in an already opened private custody directory.
    pub(super) fn in_directory(directory: Directory, name: &str) -> Result<Self> {
        let name = std::ffi::OsString::from(name);
        Self::check_target(&name)?;
        Self::at(directory, &name)
    }

    fn check_target(name: &std::ffi::OsStr) -> Result<()> {
        Name::native(name).map_err(windows_io)?;
        let display = name.to_string_lossy().to_ascii_lowercase();
        if display.starts_with(JOURNAL_PREFIX)
            || matches!(
                display.as_str(),
                WALLET_LEASE | CUSTODY_LEASE | PUBLISH_LEASE
            )
        {
            return Err(Error::Io);
        }
        Ok(())
    }

    fn at(directory: Directory, name: &std::ffi::OsStr) -> Result<Self> {
        use std::os::windows::ffi::OsStrExt;

        let target = Name::native(name).map_err(windows_io)?;
        if name.encode_wide().count() > directory.max_component_units() {
            return Err(Error::Io);
        }
        let mut hash = blake3::Hasher::new();
        for unit in name.encode_wide() {
            hash.update(&unit.to_le_bytes());
        }
        let workspace = Name::text(&format!("{JOURNAL_PREFIX}{}", hash.finalize().to_hex()))
            .map_err(windows_io)?;
        Ok(Self {
            directory,
            target,
            workspace,
        })
    }

    pub(super) fn writer(&self) -> Result<WindowsWriter<'_>> {
        let name = Name::text(WALLET_LEASE).map_err(windows_io)?;
        let handle = self
            .directory
            .handle()
            .try_clone_to_owned()
            .map_err(windows_io)?;
        let budget = DiskBudget::new(handle).map_err(windows_io)?;
        let lease =
            Lease::try_acquire_budgeted(&self.directory, &name, LeaseMode::Exclusive, &budget)
                .map_err(windows_io)?
                .ok_or(Error::Busy)?;
        Ok(WindowsWriter {
            location: self,
            _lease: lease,
            budget,
        })
    }

    fn require_absent(&self) -> Result<()> {
        self.directory.revalidate().map_err(windows_io)?;
        match self.directory.open_read(&self.target, ReaderShare::Pinned) {
            Ok(_) => Err(Error::AccountExists),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(windows_io(error)),
        }
    }

    fn has_journal(&self) -> Result<bool> {
        self.directory
            .probe(&self.workspace)
            .map(|entry| entry.is_some())
            .map_err(windows_io)
    }

    fn journal(
        &self,
        available: &mut Available,
        hook: &mut impl FnMut(Barrier) -> std::io::Result<()>,
    ) -> Result<Journal<'_>> {
        let check_length = |length| {
            checked_file_len(length)
                .map(drop)
                .map_err(|_| std::io::ErrorKind::FileTooLarge.into())
        };
        if let Some(index) = self.receipt_index(available) {
            let mut hook_failed = false;
            let reopened = Journal::reopen_with_receipt(
                &self.directory,
                &self.workspace,
                &self.target,
                &available.recovery[index].receipt,
                available.storage_allowance(),
                check_length,
                &mut |barrier| {
                    let result = hook(barrier);
                    hook_failed |= result.is_err();
                    result
                },
            );
            match reopened {
                Ok((journal, charge)) => {
                    available.debit_storage(charge)?;
                    available.recovery.swap_remove(index);
                    return Ok(journal);
                }
                Err(failure) => {
                    self.record_failure(available, &failure)?;
                    // The receipt can become stale if another opener finished
                    // recovery or if the intent never reached disk.
                    if hook_failed
                        || failure.error.kind() != std::io::ErrorKind::InvalidInput
                        || failure.error.raw_os_error().is_some()
                        || failure.recovery_required
                        || failure.recovery_receipt.is_some()
                    {
                        let error = journal_open_error(failure);
                        return Err(if error == Error::Disk {
                            Error::RecoveryRequired
                        } else {
                            error
                        });
                    }
                    available.recovery.swap_remove(index);
                }
            }
        }
        match Journal::open_with_allowance(
            &self.directory,
            &self.workspace,
            &self.target,
            available.storage_allowance(),
            check_length,
            hook,
        ) {
            Ok((journal, charge)) => {
                available.debit_storage(charge)?;
                Ok(journal)
            }
            Err(failure) => {
                self.record_failure(available, &failure)?;
                Err(journal_open_error(failure))
            }
        }
    }

    fn receipt_index(&self, available: &Available) -> Option<usize> {
        available.recovery.iter().position(|pending| {
            pending.parent == self.directory.identity() && pending.workspace == self.workspace
        })
    }

    fn record_failure(&self, available: &mut Available, failure: &PublishError) -> Result<()> {
        if let Some(charge) = failure.charge {
            available.debit_storage(charge)?;
        }
        if let Some(&receipt) = failure.recovery_receipt.as_deref() {
            if let Some(index) = self.receipt_index(available) {
                available.recovery[index].receipt = receipt;
            } else {
                available.recovery.push(PendingReceipt {
                    parent: self.directory.identity(),
                    workspace: self.workspace.clone(),
                    receipt,
                });
            }
        }
        Ok(())
    }

    fn open_read(&self, available: &mut Available) -> Result<PinnedFile> {
        if self.has_journal()? {
            let _writer = self.writer()?;
            return self
                .journal(available, &mut |_| Ok(()))?
                .read(ReaderShare::Pinned)
                .map_err(windows_io);
        }
        if let Some(index) = self.receipt_index(available) {
            available.recovery.swap_remove(index);
        }
        // A private standalone v1 file can be copied from another platform.
        // An absent one keeps its native kind, as the Unix directory-relative
        // open does: a custody directory may hold no keystore yet.
        self.directory
            .open_read(&self.target, ReaderShare::Pinned)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => Error::native_io(error),
                _ => windows_io(error),
            })
    }

    fn read_bytes(&self, source: &PinnedFile, available: &Available) -> Result<Vec<u8>> {
        let before = source.stamp().map_err(windows_io)?;
        let file_len = checked_file_len(before.length)?;
        available.check_memory(file_len)?;
        let mut file = Vec::new();
        file.try_reserve_exact(file_len)
            .map_err(|_| Error::Memory)?;
        file.resize(file_len, 0);
        source
            .io()
            .read_exact_at(0, &mut file)
            .map_err(|error| windows_io(error.into()))?;
        self.directory.revalidate().map_err(windows_io)?;
        let verified = self
            .directory
            .open_read(&self.target, ReaderShare::Pinned)
            .map_err(windows_io)?;
        let after = verified.stamp().map_err(windows_io)?;
        if before != after {
            return Err(Error::InvalidFile);
        }
        Ok(file)
    }

    fn contains_ciphertext(&self, ciphertext: &[u8]) -> Result<bool> {
        let file = self
            .directory
            .open_read(&self.target, ReaderShare::Pinned)
            .map_err(windows_io)?;
        if file.stamp().map_err(windows_io)?.length != ciphertext.len() as u64 {
            return Ok(false);
        }
        const CHUNK_BYTES: usize = 4096;
        let mut buffer = [0; CHUNK_BYTES];
        for (index, expected) in ciphertext.chunks(CHUNK_BYTES).enumerate() {
            let current = &mut buffer[..expected.len()];
            file.io()
                .read_exact_at((index * CHUNK_BYTES) as u64, current)
                .map_err(|error| windows_io(error.into()))?;
            if current != expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(windows)]
pub(super) struct WindowsWriter<'a> {
    location: &'a WindowsWallet,
    _lease: Lease,
    budget: DiskBudget,
}

#[cfg(windows)]
impl WindowsWriter<'_> {
    /// Admit the first save of a `file_len`-byte keystore and, with
    /// `index_len`, the public account index published before it.
    fn check_create_storage(
        &self,
        file_len: usize,
        index_len: Option<usize>,
        available: &Available,
        has_journal: bool,
    ) -> Result<()> {
        let saved = if has_journal {
            1
        } else {
            let lease = Name::text(PUBLISH_LEASE).map_err(windows_io)?;
            // Workspace, two slots and stage, plus the shared writer lease
            // when it is missing. The custody lease has its own admission.
            4 + u64::from(
                self.location
                    .directory
                    .probe(&lease)
                    .map_err(windows_io)?
                    .is_none(),
            )
        };
        // The index is one more entry with its own allocation. Whichever of
        // the two publications creates the writer lease is charged for it.
        let entries = saved + u64::from(index_len.is_some());
        let length = file_len as u64;
        let index = index_len.map_or(0, |index| index as u64);
        let redo = Journal::first_redo_size(&self.location.target, length).map_err(windows_io)?;
        let allowance = available.storage_allowance();
        if allowance.entries < entries {
            return Err(Error::Disk);
        }
        let capacity = self.budget.measure().map_err(windows_io)?;
        let bytes = capacity
            .allocation_bytes([length, redo, index])
            .map_err(windows_io)?;
        if allowance.bytes < bytes {
            return Err(Error::Disk);
        }
        // The journal reserves another allocation unit for its rename.
        // This is physical headroom and does not debit the caller.
        let growth = [(length, length), (redo, redo), (index, index), (1, 0)].map(
            |(physical_bytes, stream_bytes)| DiskGrowth {
                physical_bytes,
                stream_bytes,
            },
        );
        self.budget
            .try_reserve_growth(&growth)
            .map_err(windows_io)?
            .ok_or(Error::Disk)?;
        Ok(())
    }

    /// The journal separately serializes publication and replay under its writer lease.
    pub(super) fn save(
        &self,
        password: &str,
        payload: &[u8],
        available: &mut Available,
        cancelled: &impl Fn() -> bool,
        mode: Save,
        hook: &mut impl FnMut(Barrier) -> std::io::Result<()>,
    ) -> Result<()> {
        if password.is_empty() {
            return Err(Error::PasswordRequired);
        }
        if matches!(mode, Save::Create) {
            self.location.require_absent()?;
        }
        let file_len = file_size(payload.len())?;
        available.check_memory(file_len)?;
        let ciphertext = keystore::encrypt_with(password, payload, |work| {
            checkpoint(cancelled)?;
            available.charge(keystore_work(work, password.len()))
        })?;
        self.save_ciphertext(&ciphertext, available, cancelled, mode, hook)
    }

    pub(super) fn save_ciphertext(
        &self,
        ciphertext: &[u8],
        available: &mut Available,
        cancelled: &impl Fn() -> bool,
        mode: Save,
        hook: &mut impl FnMut(Barrier) -> std::io::Result<()>,
    ) -> Result<()> {
        checkpoint(cancelled)?;
        let create = matches!(mode, Save::Create);
        if create {
            self.location.require_absent()?;
        }
        let length = ciphertext.len() as u64;
        checked_file_len(length)?;
        let mut refused = None;
        let opened = self.location.journal(available, &mut |barrier| {
            hook(barrier)?;
            // Recovery may be completing an intent from an earlier save.
            // Bootstrap has no such intent.
            if matches!(
                barrier,
                Barrier::Before(
                    Operation::AcquireLease
                        | Operation::BootstrapDirectory
                        | Operation::BootstrapSlot
                        | Operation::BootstrapFlush
                ) | Barrier::After(
                    Operation::AcquireLease
                        | Operation::BootstrapDirectory
                        | Operation::BootstrapSlot
                        | Operation::BootstrapFlush
                )
            ) && let Err(error) = checkpoint(cancelled)
            {
                refused = Some(error);
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            Ok(())
        });
        let mut journal = opened.map_err(|error| refused.unwrap_or(error))?;
        match (mode, journal.generation()) {
            (Save::Create, Some(_)) => return Err(Error::AccountExists),
            (Save::Replace, None) => return Err(Error::Io),
            (Save::Replace, Some(0)) => {
                let current = journal.read(ReaderShare::Replaceable).map_err(windows_io)?;
                let standalone = self.location.read_bytes(&current, available)?;
                keystore::check_framing(&standalone)?;
            }
            _ => {}
        }
        checkpoint(cancelled)?;

        let mut before_intent = true;
        let saved = journal.commit_with_allowance(
            ciphertext,
            length,
            CommitOptions {
                sealed: false,
                allowance: available.storage_allowance(),
            },
            |staged| {
                if staged.length()? != length {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                Ok(())
            },
            &mut |barrier| {
                hook(barrier)?;
                if before_intent {
                    let result = checkpoint(cancelled).and_then(|()| {
                        if create && barrier == Barrier::Before(Operation::WriteIntent) {
                            self.location.require_absent()
                        } else {
                            Ok(())
                        }
                    });
                    if let Err(error) = result {
                        refused = Some(error);
                        return Err(std::io::ErrorKind::Interrupted.into());
                    }
                    // Once the journal starts writing intent, it must finish
                    // publication or preserve the intent for recovery.
                    before_intent = barrier != Barrier::Before(Operation::WriteIntent);
                }
                Ok(())
            },
        );
        match saved {
            Ok(receipt) => available.debit_storage(receipt.charge),
            Err(failure) => {
                self.location.record_failure(available, &failure)?;
                if failure.progress == Progress::Published
                    && self.location.contains_ciphertext(ciphertext) == Ok(true)
                {
                    return Err(Error::Published);
                }
                let error = journal_error(failure);
                // Cancellation and an occupied pre-intent target are final
                // only if the journal could finish rolling back.
                Err(if error == Error::RecoveryRequired {
                    error
                } else {
                    refused.unwrap_or(error)
                })
            }
        }
    }
}

#[cfg(windows)]
fn journal_open_error(failure: PublishError) -> Error {
    if failure.error.kind() == std::io::ErrorKind::FileTooLarge {
        return Error::InvalidFile;
    }
    journal_error(failure)
}

#[cfg(windows)]
fn journal_error(failure: PublishError) -> Error {
    if failure.retryable_sharing() {
        return Error::Busy;
    }
    match failure.recovery_state() {
        RecoveryState::DestinationOccupied => Error::DestinationOccupied,
        RecoveryState::Required => Error::RecoveryRequired,
        RecoveryState::None => windows_io(failure.error),
    }
}

#[cfg(windows)]
fn windows_io(error: std::io::Error) -> Error {
    const ERROR_TOO_MANY_OPEN_FILES: i32 = 4;
    if error.raw_os_error() == Some(ERROR_TOO_MANY_OPEN_FILES) {
        return Error::native_io(error);
    }
    if is_sharing_violation(&error) {
        return Error::Busy;
    }
    match error.kind() {
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => Error::Disk,
        std::io::ErrorKind::WouldBlock => Error::Busy,
        std::io::ErrorKind::AlreadyExists => Error::AccountExists,
        std::io::ErrorKind::FileTooLarge => Error::InvalidFile,
        std::io::ErrorKind::OutOfMemory => Error::Memory,
        _ => Error::Io,
    }
}

#[cfg(all(test, windows))]
#[test]
fn windows_descriptor_shortage_keeps_the_native_code() {
    let error = std::io::Error::from_raw_os_error(4);
    let kind = error.kind();
    assert_eq!(
        windows_io(error),
        Error::NativeIo {
            code: Some(4),
            kind,
        }
    );
}

fn recovery_seed(
    entropy: &[u8; 32],
    passphrase: &str,
    file_len: usize,
    available: &mut Available,
    cancelled: &impl Fn() -> bool,
) -> Result<RecoverySeed> {
    available.check_input_memory(file_len, passphrase.len())?;
    RecoverySeed::from_entropy_with(entropy, passphrase, Error::Memory, |units| {
        checkpoint(cancelled)?;
        available.charge(units)
    })
}

fn primary(seed: RecoverySeed, index: u32, available: &mut Available) -> Result<PublicKey> {
    available.charge(HYBRID_KEY_WORK)?;
    Ok(seed.derive_hybrid(index, 0)?.public_key()?)
}

fn keystore_work(work: keystore::Work, password_len: usize) -> u64 {
    match work {
        keystore::Work::Argon2 => ARGON2_WORK + password_len as u64,
        keystore::Work::Authenticate(bytes) => bytes as u64,
    }
}

fn password(terminal: &mut impl PrivateTerminal) -> Result<&str> {
    let password = terminal.secret(Prompt::KeystorePassword)?;
    if password.is_empty() {
        return Err(Error::PasswordRequired);
    }
    Ok(password)
}

fn initial_payload_size(label: &Label) -> usize {
    let label_size = label.as_str().len();
    let wallet = 2 + 1 + 32 + 1 + 4 + 1;
    let descriptor = 8 + 32 + count_size(label_size) + label_size + 1 + 1;
    let rule = 1 + HYBRID_BYTES;
    let coordinate = 4 + 2 + HYBRID_BYTES + 1;
    wallet + descriptor + rule + 1 + 1 + coordinate + 1
}

fn encode_initial(
    out: &mut Vec<u8>,
    entropy: &[u8; 32],
    needs_passphrase: bool,
    index: u32,
    account: Account,
    label: &Label,
    rule: &[u8],
) {
    VERSION.encode(out);
    1u8.encode(out); // entropy present
    let entropy_start = out.len();
    out.extend_from_slice(&[0; 32]);
    needs_passphrase.encode(out);
    index.encode(out);
    VarU64(1).encode(out);
    encode_default_descriptor(out, index, account, label, rule);
    // Populate the secret only after all appends, so a change to the encoder
    // cannot reallocate a buffer containing the entropy.
    out[entropy_start..][..32].copy_from_slice(entropy);
}

fn encode_default_descriptor(
    out: &mut Vec<u8>,
    index: u32,
    account: Account,
    label: &Label,
    rule: &[u8],
) {
    account.net.network_id().encode(out);
    account.net.fork_id().encode(out);
    account.id.encode(out);
    label.encode(out);
    false.encode(out); // watch_only
    1u8.encode(out); // initial present
    out.extend_from_slice(rule);
    VarU64(0).encode(out); // rotations
    VarU64(1).encode(out); // coordinates
    index.encode(out);
    0u16.encode(out);
    // Single encodes exactly one tag byte before the embedded PublicKey.
    out.extend_from_slice(&rule[1..]);
    Option::<u32>::None.encode(out);
    VarU64(0).encode(out); // credentials
}

#[cfg(unix)]
pub(super) struct LockedWallet(File);

#[cfg(windows)]
pub(super) struct LockedWallet(WindowsWallet, PinnedFile);

impl LockedWallet {
    pub(super) fn open(path: &Path, _available: &mut Available) -> Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self(private_file(path, false)?))
        }
        #[cfg(windows)]
        {
            let location = WindowsWallet::open(path)?;
            // The Unix path open reports every open failure as `Io`.
            let file = location
                .open_read(_available)
                .map_err(|error| match error {
                    Error::NativeIo {
                        kind: std::io::ErrorKind::NotFound,
                        ..
                    } => Error::Io,
                    error => error,
                })?;
            Ok(Self(location, file))
        }
    }

    #[cfg(unix)]
    #[allow(
        dead_code,
        reason = "The standalone account test reopens the wallet by path"
    )]
    pub(super) fn open_at(directory: &File, name: &str) -> Result<Self> {
        check_private(directory, true)?;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let file = File::from(
            rustix::fs::openat(directory, name, flags, Mode::empty())
                .map_err(|error| Error::native_io(error.into()))?,
        );
        Self::from_file(file)
    }

    #[cfg(unix)]
    pub(super) fn from_file(file: File) -> Result<Self> {
        check_private(&file, false)?;
        Ok(Self(file))
    }

    #[cfg(unix)]
    fn read_bytes(self, available: &Available) -> Result<Vec<u8>> {
        let file_len = checked_file_len(self.0.metadata().map_err(|_| Error::Io)?.len())?;
        available.check_memory(file_len)?;
        let mut file = Vec::new();
        file.try_reserve_exact(file_len + 1)
            .map_err(|_| Error::Memory)?;
        self.0
            .take((file_len + 1) as u64)
            .read_to_end(&mut file)
            .map_err(|_| Error::Io)?;
        if file.len() != file_len {
            return Err(Error::InvalidFile);
        }
        Ok(file)
    }

    #[cfg(windows)]
    fn read_bytes(self, available: &Available) -> Result<Vec<u8>> {
        self.0.read_bytes(&self.1, available)
    }

    /// The keystore `name` in the opened private custody directory. A
    /// pending keystore intent is settled under the keystore lease first.
    #[cfg(windows)]
    #[allow(
        dead_code,
        reason = "The standalone account test reopens the wallet by path"
    )]
    pub(super) fn open_at(directory: &CustodyDir, name: &str) -> Result<Self> {
        let location = WindowsWallet::in_directory(directory.clone(), name)?;
        let file = location.open_read(&mut Available::unmetered())?;
        Ok(Self(location, file))
    }

    pub(super) fn with_primary<T, Clock: Fn() -> Instant>(
        self,
        known: Account,
        installed: InstalledNet,
        limits: &mut UnlockLimits,
        terminal: &mut impl PrivateTerminal,
        now: Clock,
        use_primary: impl FnOnce(&mut UnlockedPrimary<'_, Clock>) -> Result<T>,
    ) -> Result<T> {
        require_signing_net(known.net, installed)?;
        let duration = limits.duration()?;
        let key = self.unlock_primary(known, &mut limits.available, terminal, true)?;
        timed_primary(key, known.net, duration, now, use_primary)
    }

    /// Unlock for a single training delegation in the same human interaction.
    #[allow(
        dead_code,
        reason = "The standalone account test uses the timed fixture unlock"
    )]
    pub(super) fn with_training_primary<T, Terminal: PrivateTerminal>(
        self,
        known: Account,
        installed: InstalledNet,
        available: &mut Available,
        terminal: &mut Terminal,
        use_primary: impl FnOnce(TrainingPrimary<'_>, &mut Terminal) -> T,
    ) -> Result<T> {
        require_signing_net(known.net, installed)?;
        let key = self.unlock_primary(known, available, terminal, true)?;
        Ok(use_primary(
            TrainingPrimary {
                key: &key,
                net: known.net,
            },
            terminal,
        ))
    }

    /// Unlock for one reviewed Master mining grant transaction (tag 42 or
    /// 43) in the same human interaction. The scope signs one transaction
    /// message and is consumed.
    #[allow(
        dead_code,
        reason = "The standalone account test does not fund mining grants"
    )]
    pub(super) fn with_grant_primary<T, Terminal: PrivateTerminal>(
        self,
        known: Account,
        installed: InstalledNet,
        available: &mut Available,
        terminal: &mut Terminal,
        use_primary: impl FnOnce(GrantPrimary<'_>, &mut Terminal) -> T,
    ) -> Result<T> {
        require_signing_net(known.net, installed)?;
        let key = self.unlock_primary(known, available, terminal, true)?;
        Ok(use_primary(
            GrantPrimary {
                key: &key,
                net: known.net,
            },
            terminal,
        ))
    }

    /// Unlock the local primary for one reviewed Tx or TxSponsor message.
    #[allow(
        dead_code,
        reason = "The standalone wallet fixture does not run the local transaction CLI"
    )]
    pub(super) fn with_transaction_primary<T, Terminal: PrivateTerminal>(
        self,
        known: Account,
        installed: InstalledNet,
        available: &mut Available,
        terminal: &mut Terminal,
        use_primary: impl FnOnce(TransactionPrimary<'_>, &mut Terminal) -> T,
    ) -> Result<T> {
        require_signing_net(known.net, installed)?;
        let key = self.unlock_primary(known, available, terminal, true)?;
        Ok(use_primary(
            TransactionPrimary {
                key: &key,
                net: known.net,
            },
            terminal,
        ))
    }

    /// One short foreground unlock. The caller reviews the account together
    /// with the changes and can only sign sole session adds and revocations.
    #[allow(dead_code, reason = "Standalone custody tests omit local enrollment")]
    pub(super) fn with_session_primary<T>(
        self,
        known: Account,
        installed: InstalledNet,
        available: &mut Available,
        terminal: &mut ConsoleTerminal,
        author: Hash,
        review: impl FnOnce(SessionPrimary<'_>, &mut ConsoleTerminal) -> T,
    ) -> Result<T> {
        require_signing_net(known.net, installed)?;
        let key = self.unlock_primary(known, available, terminal, false)?;
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(900))
            .ok_or(Error::Duration)?;
        terminal.deadline = terminal.deadline.min(deadline);
        Ok(review(
            SessionPrimary {
                key: &key,
                net: known.net,
                author,
                deadline,
            },
            terminal,
        ))
    }

    fn unlock_primary(
        self,
        known: Account,
        available: &mut Available,
        terminal: &mut impl PrivateTerminal,
        confirm: bool,
    ) -> Result<HybridSecretKey> {
        let file = self.read_bytes(available)?;
        let file_len = file.len();
        let cancelled = terminal.cancellation();
        let password = password(terminal)?;
        let decrypted = keystore::decrypt_with(password, &file, |work| {
            checkpoint(&cancelled)?;
            available.charge(keystore_work(work, password.len()))
        });
        terminal.clear_secret();
        if matches!(decrypted, Err(Error::Authentication)) {
            terminal.warn("Check your wallet password.")?;
        }
        let decrypted = decrypted?;
        drop(file);
        available.charge(1)?;
        let wallet = Wallet::parse(decrypted.expose())?;
        let selected = wallet.inspect(known, None, available, &cancelled);
        if matches!(selected, Err(Error::WrongAccount)) {
            terminal.warn("Check the recovery passphrase and selected account.")?;
        }
        let index = selected?.ok_or(Error::WatchOnly)?;
        let entropy = wallet.entropy.ok_or(Error::InvalidDescriptor)?;
        if confirm {
            terminal.confirm_account(known)?;
        }
        let passphrase = if wallet.needs_passphrase {
            let passphrase = terminal.required_passphrase()?;
            if passphrase.is_empty() {
                terminal.clear_secret();
                return Err(Error::PassphraseRequired);
            }
            passphrase
        } else {
            ""
        };
        let seed = recovery_seed(entropy, passphrase, file_len, available, &cancelled);
        terminal.clear_secret();
        let seed = seed?;
        let checked = wallet.inspect(known, Some(&seed), available, &cancelled);
        if matches!(checked, Err(Error::WrongAccount)) {
            terminal.warn("Check the recovery passphrase and selected account.")?;
        }
        checked?;
        checkpoint(&cancelled)?;
        available.charge(HYBRID_KEY_WORK)?;
        Ok(seed.derive_hybrid(index, 0)?)
    }
}

pub(super) fn checked_file_len(length: u64) -> Result<usize> {
    usize::try_from(length)
        .ok()
        .filter(|&len| len <= keystore::MAX_FILE_BYTES)
        .ok_or(Error::InvalidFile)
}

#[cfg_attr(unix, derive(Clone, Copy))]
pub(super) struct UnlockLimits {
    pub(super) requested_seconds: u32,
    pub(super) authorized_seconds: u32,
    pub(super) available: Available,
}

impl UnlockLimits {
    pub(super) fn duration(&self) -> Result<Duration> {
        if self.requested_seconds == 0 || self.requested_seconds > self.authorized_seconds {
            return Err(Error::Duration);
        }
        Ok(Duration::from_secs(u64::from(self.requested_seconds)))
    }
}

fn timed_primary<T, Clock: Fn() -> Instant>(
    key: HybridSecretKey,
    net: Net,
    duration: Duration,
    now: Clock,
    run: impl FnOnce(&mut UnlockedPrimary<'_, Clock>) -> Result<T>,
) -> Result<T> {
    let deadline = now().checked_add(duration).ok_or(Error::Duration)?;
    run(&mut UnlockedPrimary {
        key: Some(key),
        net,
        deadline,
        now: &now,
    })
}

/// Scoped to the private interaction. Neither the seed nor the key leaves it.
pub(super) struct UnlockedPrimary<'a, Clock> {
    key: Option<HybridSecretKey>,
    net: Net,
    deadline: Instant,
    now: &'a Clock,
}

impl<Clock: Fn() -> Instant> UnlockedPrimary<'_, Clock> {
    fn live_key(&mut self) -> Result<&HybridSecretKey> {
        if (self.now)() >= self.deadline {
            self.key = None;
        }
        self.key.as_ref().ok_or(Error::Expired)
    }

    pub(super) fn public_key(&mut self) -> Result<PublicKey> {
        Ok(self.live_key()?.public_key()?)
    }

    #[allow(
        dead_code,
        reason = "The standalone account test only verifies the reopened public key"
    )]
    pub(super) fn sign_training(
        &mut self,
        message: &nacre_crypto::SigningMessage,
    ) -> Result<nacre_crypto::Witness> {
        check_training_message(self.net, message)?;
        let witness = self.live_key()?.sign(message)?;
        self.live_key()?;
        Ok(witness)
    }
}

pub(super) struct TrainingPrimary<'a> {
    key: &'a HybridSecretKey,
    net: Net,
}

#[allow(
    dead_code,
    reason = "The standalone account test does not issue training grants"
)]
impl TrainingPrimary<'_> {
    pub(super) fn public_key(&self) -> Result<PublicKey> {
        Ok(self.key.public_key()?)
    }

    pub(super) fn sign(
        self,
        message: &nacre_crypto::SigningMessage,
    ) -> Result<nacre_crypto::Witness> {
        check_training_message(self.net, message)?;
        Ok(self.key.sign(message)?)
    }
}

/// One Master signature over one reviewed mining grant transaction.
#[allow(
    dead_code,
    reason = "The standalone account test does not fund mining grants"
)]
pub(super) struct GrantPrimary<'a> {
    key: &'a HybridSecretKey,
    net: Net,
}

#[allow(
    dead_code,
    reason = "The standalone account test does not fund mining grants"
)]
impl GrantPrimary<'_> {
    pub(super) fn public_key(&self) -> Result<PublicKey> {
        Ok(self.key.public_key()?)
    }

    pub(super) fn sign_tx(
        self,
        message: &nacre_crypto::SigningMessage,
    ) -> Result<nacre_crypto::Witness> {
        if message.net() != self.net {
            return Err(Error::WrongNet);
        }
        if message.purpose() != nacre_crypto::SigningPurpose::Tx {
            return Err(Error::UnsupportedDescriptor);
        }
        Ok(self.key.sign(message)?)
    }
}

#[allow(dead_code, reason = "Standalone custody tests omit local enrollment")]
pub(super) struct SessionPrimary<'a> {
    key: &'a HybridSecretKey,
    net: Net,
    author: Hash,
    deadline: Instant,
}

#[allow(dead_code, reason = "Standalone custody tests omit local enrollment")]
impl SessionPrimary<'_> {
    pub(super) fn public_key(&self) -> Result<PublicKey> {
        Ok(self.key.public_key()?)
    }
    pub(super) fn sign_change(
        &self,
        core: &[u8],
        policy: nacre_ledger::AuthorityPolicy,
    ) -> Result<nacre_crypto::Witness> {
        let tx = nacre_ledger::UnsignedTx::read(core, policy)?;
        if tx.sender().participant.account != self.author
            || tx.sender().signer != nacre_ledger::Signer::Master
            || tx.sponsor().is_some()
            || !matches!(tx.tags(), [3 | 4])
            || tx.tip() != 0
        {
            return Err(Error::UnsupportedDescriptor);
        }
        let message = nacre_crypto::SigningMessage::from_core_version(
            self.net,
            nacre_crypto::SigningPurpose::Tx,
            policy.transaction_version(),
            core,
        )?;
        if Instant::now() >= self.deadline {
            return Err(Error::Expired);
        }
        Ok(self.key.sign(&message)?)
    }
}

pub(super) struct TransactionPrimary<'a> {
    key: &'a HybridSecretKey,
    net: Net,
}

#[allow(
    dead_code,
    reason = "The standalone wallet fixture does not run the local transaction CLI"
)]
impl TransactionPrimary<'_> {
    pub(super) fn public_key(&self) -> Result<PublicKey> {
        Ok(self.key.public_key()?)
    }

    pub(super) fn sign(
        self,
        message: &nacre_crypto::SigningMessage,
    ) -> Result<nacre_crypto::Witness> {
        self.sign_message(message)
    }

    pub(super) fn sign_with_opening(
        self,
        message: &nacre_crypto::SigningMessage,
        opening: Option<&nacre_crypto::SigningMessage>,
    ) -> Result<(nacre_crypto::Witness, Option<nacre_crypto::Witness>)> {
        if let Some(opening) = opening
            && (message.purpose() != nacre_crypto::SigningPurpose::Tx
                || opening.purpose() != nacre_crypto::SigningPurpose::Tx)
        {
            return Err(Error::UnsupportedDescriptor);
        }
        let parent = self.sign_message(message)?;
        let opening = opening
            .map(|message| self.sign_message(message))
            .transpose()?;
        Ok((parent, opening))
    }

    fn sign_message(
        &self,
        message: &nacre_crypto::SigningMessage,
    ) -> Result<nacre_crypto::Witness> {
        if message.net() != self.net {
            return Err(Error::WrongNet);
        }
        if !matches!(
            message.purpose(),
            nacre_crypto::SigningPurpose::Tx | nacre_crypto::SigningPurpose::TxSponsor
        ) {
            return Err(Error::UnsupportedDescriptor);
        }
        Ok(self.key.sign(message)?)
    }
}

fn check_training_message(net: Net, message: &nacre_crypto::SigningMessage) -> Result<()> {
    if message.net() != net {
        return Err(Error::WrongNet);
    }
    if message.purpose() != nacre_crypto::SigningPurpose::TrainingDelegate {
        return Err(Error::UnsupportedDescriptor);
    }
    Ok(())
}

struct Wallet<'a> {
    entropy: Option<&'a [u8; 32]>,
    needs_passphrase: bool,
    high_water: u32,
    descriptors: &'a [u8],
}

#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "Descriptor custody commands use the Unix CLI")
)]
struct Descriptor<'a> {
    account: Account,
    label: Label,
    fields: DescriptorFields,
    bytes: &'a [u8],
}

impl<'a> Wallet<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if u16::decode(&mut reader)? != VERSION {
            return Err(Error::InvalidDescriptor);
        }
        let entropy = match u8::decode(&mut reader)? {
            0 => None,
            1 => Some(
                reader
                    .take(32)?
                    .try_into()
                    .map_err(|_| Error::InvalidDescriptor)?,
            ),
            _ => return Err(Error::InvalidDescriptor),
        };
        let needs_passphrase = bool::decode(&mut reader)?;
        let high_water = u32::decode(&mut reader)?;
        if entropy.is_none() && (needs_passphrase || high_water != 0) {
            return Err(Error::InvalidDescriptor);
        }
        Ok(Self {
            entropy,
            needs_passphrase,
            high_water,
            descriptors: reader.remaining_bytes(),
        })
    }

    fn inspect(
        &self,
        known: Account,
        seed: Option<&RecoverySeed>,
        available: &mut Available,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Option<u32>> {
        let records = self.records(seed, available, cancelled)?;
        if !records.is_empty() && !records.iter().any(|record| record.account.net == known.net) {
            return Err(Error::WrongNet);
        }
        let record = records
            .iter()
            .find(|record| record.account == known)
            .ok_or(Error::WrongAccount)?;
        match (record.fields.watch_only, record.fields.primary) {
            (true, _) => Ok(None),
            (false, Some(index)) => Ok(Some(index)),
            _ => Err(Error::UnsupportedDescriptor),
        }
    }

    fn records(
        &self,
        seed: Option<&RecoverySeed>,
        available: &mut Available,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Vec<Descriptor<'a>>> {
        checkpoint(cancelled)?;
        available.charge(1)?;
        let mut reader = Reader::new(self.descriptors);
        let count = bounded_count(&mut reader, MAX_ACCOUNTS)?;
        reader.require(count * 46)?;
        let mut seen = HashSet::new();
        seen.try_reserve(count).map_err(|_| Error::Memory)?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(count)
            .map_err(|_| Error::Memory)?;
        let mut has_local = false;
        for _ in 0..count {
            let bytes = reader.remaining_bytes();
            checkpoint(cancelled)?;
            // Each descriptor's fixed parsing, label, initial rule and account check.
            available.charge(HYBRID_BYTES as u64)?;
            let net = Net::new(u32::decode(&mut reader)?, u32::decode(&mut reader)?)
                .map_err(|_| Error::InvalidDescriptor)?;
            let id = Hash::decode(&mut reader)?;
            if !seen.insert((net.network_id(), net.fork_id(), id)) {
                return Err(Error::DuplicateAccount);
            }
            let label = Label::decode(&mut reader)?;
            let fields = descriptor(&mut reader, id, self.high_water, seed, available, cancelled)?;
            has_local |= fields.has_local;
            records.push(Descriptor {
                account: Account { net, id },
                label,
                fields,
                bytes: &bytes[..bytes.len() - reader.remaining()],
            });
        }
        if reader.remaining() != 0 || self.entropy.is_some() != has_local {
            return Err(Error::InvalidDescriptor);
        }
        Ok(records)
    }
}

pub(super) fn bounded_count(reader: &mut Reader<'_>, maximum: u64) -> Result<usize> {
    let count = VarU64::decode(reader)?.0;
    if count > maximum {
        return Err(Error::InvalidDescriptor);
    }
    usize::try_from(count).map_err(|_| Error::InvalidDescriptor)
}

struct DescriptorFields {
    has_local: bool,
    primary: Option<u32>,
    watch_only: bool,
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "Unix custody reports external credentials")
    )]
    external: bool,
}

fn external_credential(rule: &AuthRule) -> bool {
    match rule {
        AuthRule::Single(key) => matches!(key.as_ref(), PublicKey::Passkey { .. }),
        AuthRule::Threshold { keys, .. } => keys
            .as_slice()
            .iter()
            .any(|entry| matches!(entry.key.as_ref(), PublicKey::Passkey { .. })),
        AuthRule::Recovery {
            primary, recovery, ..
        } => external_credential(primary) || external_credential(recovery),
    }
}

fn descriptor(
    reader: &mut Reader<'_>,
    id: Hash,
    high_water: u32,
    seed: Option<&RecoverySeed>,
    available: &mut Available,
    cancelled: &impl Fn() -> bool,
) -> Result<DescriptorFields> {
    let watch_only = bool::decode(reader)?;
    let initial = match u8::decode(reader)? {
        0 if watch_only => None,
        1 => {
            let rule = reader.remaining_bytes();
            if rule.first().is_some_and(|&tag| tag > 2) {
                return Err(Error::UnsupportedDescriptor);
            }
            let decoded = AuthRule::decode(reader)?;
            available.charge(decoded.encoded_len().saturating_sub(1 + HYBRID_BYTES) as u64)?;
            decoded.validate_keys()?;
            if h(
                HashContext::Account,
                &rule[..rule.len() - reader.remaining()],
            ) != id
            {
                return Err(Error::WrongAccount);
            }
            Some(decoded)
        }
        _ => return Err(Error::InvalidDescriptor),
    };
    let mut external = initial.as_ref().is_some_and(external_credential);
    let rotations = bounded_count(reader, MAX_ROTATIONS)?;
    for _ in 0..rotations {
        checkpoint(cancelled)?;
        let rule = AuthRule::decode(reader)?;
        available.charge(rule.encoded_len() as u64)?;
        rule.validate_keys()?;
        external |= external_credential(&rule);
    }
    let count = bounded_count(reader, MAX_COORDINATES)?;
    if watch_only && count != 0 {
        return Err(Error::InvalidDescriptor);
    }
    let default = match &initial {
        Some(AuthRule::Single(key)) if matches!(key.as_ref(), PublicKey::Hybrid { .. }) => {
            Some(key.as_ref())
        }
        _ => None,
    };
    let primary = coordinates(
        reader, count, high_water, seed, default, available, cancelled,
    )?;
    let credentials = bounded_count(reader, MAX_CREDENTIALS)?;
    for _ in 0..credentials {
        checkpoint(cancelled)?;
        let key = public_key(reader)?;
        let credential = BoundedBytes::<1024>::decode(reader)?;
        Hash::decode(reader)?;
        let origin = BoundedString::<512>::decode(reader)?;
        available.charge((66 + credential.as_slice().len() + origin.as_str().len()) as u64)?;
        if !matches!(key, PublicKey::Passkey { .. })
            || credential.as_slice().is_empty()
            || origin.as_str().is_empty()
        {
            return Err(Error::InvalidDescriptor);
        }
        key.validate()?;
    }
    Ok(DescriptorFields {
        has_local: count != 0,
        primary: primary.filter(|_| rotations == 0),
        watch_only,
        external: external || credentials != 0,
    })
}

fn public_key(reader: &mut Reader<'_>) -> Result<PublicKey> {
    Ok(match u8::decode(reader)? {
        0 => PublicKey::Hybrid {
            ml_dsa_65: <[u8; 1952]>::decode(reader)?,
            ed25519: Hash::decode(reader)?,
        },
        1 => PublicKey::HybridSlh {
            slh_dsa_shake_128s: Hash::decode(reader)?,
            ed25519: Hash::decode(reader)?,
        },
        2 => PublicKey::Passkey {
            p256: <[u8; 33]>::decode(reader)?,
        },
        _ => return Err(Error::InvalidDescriptor),
    })
}

fn coordinates(
    reader: &mut Reader<'_>,
    count: usize,
    high_water: u32,
    seed: Option<&RecoverySeed>,
    initial: Option<&PublicKey>,
    available: &mut Available,
    cancelled: &impl Fn() -> bool,
) -> Result<Option<u32>> {
    reader.require(count * (4 + 2 + 65 + 1))?;
    let mut slots = HashSet::new();
    slots.try_reserve(count).map_err(|_| Error::Memory)?;
    let mut primary = None;
    for _ in 0..count {
        checkpoint(cancelled)?;
        let start = reader.remaining();
        let account = u32::decode(reader)?;
        let slot = u16::decode(reader)?;
        if account > high_water || !slots.insert((account, slot)) {
            return Err(Error::InvalidDescriptor);
        }
        let key = public_key(reader)?;
        let session = Option::<u32>::decode(reader)?;
        // Keep the existing fixed coordinate charge for sessions.
        let session_bytes = if session.is_some() {
            size_of::<u32>()
        } else {
            0
        };
        available.charge((start - reader.remaining() - session_bytes) as u64)?;
        if (slot < SESSION_START && session.is_some()) || matches!(key, PublicKey::Passkey { .. }) {
            return Err(Error::InvalidDescriptor);
        }
        if slot == 0 && initial == Some(&key) && primary.replace(account).is_some() {
            return Err(Error::InvalidDescriptor);
        }
        if let Some(seed) = seed {
            available.charge(HYBRID_KEY_WORK)?;
            let derived = match key {
                PublicKey::Hybrid { .. } => seed.derive_hybrid(account, slot)?.public_key()?,
                PublicKey::HybridSlh { .. } => seed.derive_hybrid_slh(account, slot).public_key(),
                PublicKey::Passkey { .. } => return Err(Error::InvalidDescriptor),
            };
            if derived != key {
                return Err(Error::WrongAccount);
            }
        }
    }
    Ok(primary)
}

#[cfg(all(test, unix))]
#[test]
#[allow(unsafe_code)]
fn private_mode_covers_the_wait_and_flushes_typeahead_on_exit() {
    use nix::libc;
    use std::{
        os::fd::{AsRawFd, FromRawFd},
        ptr,
    };
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes two distinct, owned descriptors on success.
    let (mut master, slave) = unsafe {
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut()
            ),
            0
        );
        (File::from_raw_fd(master), File::from_raw_fd(slave))
    };
    let fd = slave.as_raw_fd();
    let mode = || {
        let mut settings = std::mem::MaybeUninit::uninit();
        // SAFETY: the slave is open and tcgetattr initializes settings.
        unsafe {
            assert_eq!(libc::tcgetattr(fd, settings.as_mut_ptr()), 0);
            settings.assume_init().c_lflag
        }
    };
    let before = mode();
    {
        let _guard = TerminalMode::protect(fd).unwrap();
        assert_eq!(mode() & (libc::ECHO | libc::ICANON | libc::ISIG), 0);
        master.write_all(b"early\n").unwrap();
    }
    assert_eq!(mode(), before);
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [
        PollFd::new(&slave, PollFlags::IN),
        PollFd::new(&master, PollFlags::IN),
    ];
    assert_eq!(poll(&mut fds, Some(&Timespec::default())).unwrap(), 0);
}
