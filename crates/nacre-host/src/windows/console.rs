//! Private console input and pseudoconsole attachment on Windows.

use std::{
    cell::RefCell,
    fs::File,
    io,
    os::windows::io::{AsHandle, AsRawHandle},
    ptr::{null, null_mut},
    sync::{Mutex, MutexGuard},
    time::Instant,
};

use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
    System::Console::{
        COORD, ClosePseudoConsole, CreatePseudoConsole, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
        ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, FlushConsoleInputBuffer,
        GetConsoleMode, GetNumberOfConsoleInputEvents, GetStdHandle, HPCON, INPUT_RECORD,
        KEY_EVENT, LEFT_CTRL_PRESSED, RIGHT_CTRL_PRESSED, ReadConsoleInputW, STD_INPUT_HANDLE,
        SetConsoleMode, WriteConsoleW,
    },
};

use super::{
    check,
    process::{Cancellation, owned, wait_ready, wipe},
};

static PRIVATE_CONSOLE: Mutex<()> = Mutex::new(());

/// Read the state of the console cancellation event without waiting.
pub fn cancellation_requested(cancel: &Cancellation) -> io::Result<bool> {
    match wait_ready(cancel.as_handle(), Instant::now(), None) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(false),
        Err(error) => Err(error),
    }
}

/// Access the attached console independently of stdout and stderr. The caller
/// must have exclusive use of the console input buffer for the session, including
/// across processes. This type also prevents concurrent readers in this process.
pub struct PrivateConsole {
    interaction_mode: Option<u32>,
    input: File,
    output: File,
    skip_lf: bool,
    pending_endings: Option<(u16, u16)>,
    _exclusive: MutexGuard<'static, ()>,
}

impl PrivateConsole {
    pub fn open() -> io::Result<Self> {
        let exclusive = PRIVATE_CONSOLE
            .try_lock()
            .map_err(|error| io::Error::new(io::ErrorKind::WouldBlock, error.to_string()))?;
        let input = open_device("CONIN$")?;
        let output = open_device("CONOUT$")?;
        console_mode(&input)?;
        console_mode(&output)?;
        Ok(Self {
            interaction_mode: None,
            input,
            output,
            skip_lf: false,
            pending_endings: None,
            _exclusive: exclusive,
        })
    }

    /// Require real stdin console input before opening an approval prompt.
    #[allow(unsafe_code)]
    pub fn open_for_approval() -> io::Result<Self> {
        let mut mode = 0;
        let mut count = 0;
        // SAFETY: the process owns the standard handle and both query outputs stay writable.
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            check(GetConsoleMode(input, &mut mode))?;
            check(GetNumberOfConsoleInputEvents(input, &mut count))?;
        }
        Self::open()
    }

    /// Both private handles are still console devices: the process has not
    /// been detached from the console its interaction opened.
    pub fn check_attached(&self) -> io::Result<()> {
        console_mode(&self.input)?;
        console_mode(&self.output).map(drop)
    }

    /// Send public prompt text only to CONOUT$.
    #[allow(unsafe_code)]
    pub fn write_prompt(&self, prompt: &str) -> io::Result<()> {
        let units: Vec<_> = prompt.encode_utf16().collect();
        let mut rest = units.as_slice();
        while !rest.is_empty() {
            let count = prompt_count(rest.len())?;
            let mut written = 0;
            // SAFETY: the session owns the output handle; the borrowed slice
            // and writable count remain live through the synchronous write.
            unsafe {
                check(WriteConsoleW(
                    self.output.as_raw_handle(),
                    rest.as_ptr(),
                    count,
                    &mut written,
                    null(),
                ))?;
            }
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = rest
                .get(written as usize..)
                .ok_or(io::ErrorKind::InvalidData)?;
        }
        Ok(())
    }

    /// Keep the private mode between prompts, including archive inspection.
    pub fn protect_interaction(&mut self) -> io::Result<()> {
        if self.interaction_mode.is_none() {
            let mut input = self.begin_input()?;
            input.console.interaction_mode = Some(input.original_mode);
            input.restore = false;
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub fn discard_early_input(&mut self) -> io::Result<()> {
        self.pending_endings = None;
        self.skip_lf = false;
        let mut record = InputRecord(INPUT_RECORD::default());
        let mut pending = 0;
        // SAFETY: this session owns the input handle and the writable count.
        check(unsafe { GetNumberOfConsoleInputEvents(self.input.as_raw_handle(), &mut pending) })?;
        for _ in 0..pending {
            if let Some((_, _, _, unit)) = record.read_key(self.input.as_handle())?
                && matches!(unit.0, 3 | 4 | 27)
            {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        Ok(())
    }

    /// Disable echo before prompting. Dropping this guard restores the exact
    /// previous mode. Do not write prompt responses to any stream.
    #[allow(unsafe_code)]
    pub fn begin_input(&mut self) -> io::Result<ConsoleInput<'_>> {
        let original_mode = console_mode(&self.input)?;
        let mode = original_mode
            & !(ENABLE_ECHO_INPUT
                | ENABLE_LINE_INPUT
                | ENABLE_PROCESSED_INPUT
                | ENABLE_VIRTUAL_TERMINAL_INPUT);
        // SAFETY: the console input File remains owned by this session.
        unsafe { check(SetConsoleMode(self.input.as_raw_handle(), mode))? };
        Ok(ConsoleInput {
            console: self,
            original_mode,
            restore: true,
        })
    }
}

impl Drop for PrivateConsole {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Some(original) = self.interaction_mode {
            // SAFETY: the session still owns the handles until drop returns.
            unsafe {
                FlushConsoleInputBuffer(self.input.as_raw_handle());
                SetConsoleMode(self.input.as_raw_handle(), original);
            }
        }
    }
}

#[allow(unsafe_code)]
fn open_device(name: &str) -> io::Result<File> {
    let name: Vec<_> = name.encode_utf16().chain([0]).collect();
    // SAFETY: the device name stays readable through the call, which returns an owned handle.
    owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    })
    .map(File::from)
}

fn prompt_count(units: usize) -> io::Result<u32> {
    u32::try_from(units).map_err(|_| io::ErrorKind::InvalidInput.into())
}

#[allow(unsafe_code)]
fn console_mode(file: &File) -> io::Result<u32> {
    let mut mode = 0;
    // SAFETY: the borrowed File keeps the handle open and mode is writable.
    unsafe { check(GetConsoleMode(file.as_raw_handle(), &mut mode))? };
    Ok(mode)
}

/// Owns the temporarily changed input mode.
pub struct ConsoleInput<'a> {
    console: &'a mut PrivateConsole,
    original_mode: u32,
    restore: bool,
}

impl ConsoleInput<'_> {
    pub fn write_prompt(&self, prompt: &str) -> io::Result<()> {
        self.console.write_prompt(prompt)
    }

    /// Read one logical line and remove its terminal line ending. An immediately
    /// following LF is consumed after CR, even if it arrives on the next read.
    /// The caller sets the decoded UTF-8 byte limit. Cancellation, timeout and
    /// invalid input discard the incomplete line and flush pending input before
    /// restoring the mode.
    pub fn read_line(
        mut self,
        max_bytes: usize,
        deadline: Instant,
        cancel: Option<&Cancellation>,
    ) -> io::Result<PrivateLine> {
        let result = self.read(max_bytes, deadline, cancel);
        let cleanup = self.finish(result.is_err());
        cleanup?;
        result
    }

    #[allow(unsafe_code)]
    fn finish(&mut self, flush: bool) -> io::Result<()> {
        let raw = self.console.input.as_raw_handle();
        // SAFETY: input is live for both operations, and remains private.
        let flushed = if flush {
            self.console.skip_lf = false;
            self.console.pending_endings = None;
            // SAFETY: the session owns this console input handle through the flush.
            unsafe { check(FlushConsoleInputBuffer(raw)) }
        } else {
            Ok(())
        };
        // SAFETY: the session still owns the input handle and its saved mode.
        let restored = unsafe { check(SetConsoleMode(raw, self.original_mode)) };
        self.restore = restored.is_err();
        restored.and(flushed)
    }

    fn read(
        &mut self,
        max_bytes: usize,
        deadline: Instant,
        cancel: Option<&Cancellation>,
    ) -> io::Result<PrivateLine> {
        let mut line = PrivateLine(Vec::new());
        let mut decoder = Utf16Unit(0);
        let mut record = InputRecord(INPUT_RECORD::default());
        loop {
            let (key_code, controls, repeats, unit) =
                if let Some((unit, repeats)) = self.console.pending_endings.take() {
                    if let Some(cancel) = cancel {
                        match wait_ready(cancel.as_handle(), Instant::now(), None) {
                            Ok(()) => return Err(io::ErrorKind::Interrupted.into()),
                            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                            Err(error) => return Err(error),
                        }
                    }
                    console_deadline(Instant::now(), deadline)?;
                    (0, 0, repeats, Utf16Unit(unit))
                } else {
                    let handle = self.console.input.as_handle();
                    wait_ready(handle, deadline, cancel)?;
                    console_deadline(Instant::now(), deadline)?;
                    let Some(key) = record.read_key(handle)? else {
                        continue;
                    };
                    key
                };
            for remaining in (0..repeats).rev() {
                let skip_lf = std::mem::take(&mut self.console.skip_lf);
                if skip_lf && unit.0 == 10 {
                    continue;
                }
                match unit.0 {
                    3 if controls & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED) != 0 => {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    8 if key_code == 8 => {
                        if decoder.0 == 0 {
                            line.pop();
                        } else {
                            wipe(std::slice::from_mut(&mut decoder.0));
                        }
                    }
                    10 | 13 => {
                        if decoder.0 != 0 {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        self.console.skip_lf = unit.0 == 13;
                        self.console.pending_endings =
                            (remaining != 0).then_some((unit.0, remaining));
                        return Ok(line);
                    }
                    _ => {
                        if let Some(character) = decoder.decode(unit.0)? {
                            line.push(character, max_bytes)?;
                        }
                    }
                }
            }
        }
    }
}

impl Drop for ConsoleInput<'_> {
    fn drop(&mut self) {
        if self.restore {
            let _ = self.finish(true);
        }
    }
}

fn console_deadline(now: Instant, deadline: Instant) -> io::Result<()> {
    if now >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

struct InputRecord(INPUT_RECORD);

impl InputRecord {
    #[allow(unsafe_code)]
    fn read_key(
        &mut self,
        input: std::os::windows::io::BorrowedHandle<'_>,
    ) -> io::Result<Option<(u16, u32, u16, Utf16Unit)>> {
        let mut count = 0;
        // SAFETY: the session owns the signaled input and reads it exclusively.
        // The record and count outputs remain writable for this synchronous read.
        check(unsafe { ReadConsoleInputW(input.as_raw_handle(), &mut self.0, 1, &mut count) })?;
        if count == 0 || self.0.EventType != KEY_EVENT as u16 {
            return Ok(None);
        }
        // SAFETY: the initialized record is a key event from the Unicode API.
        let (key_down, key_code, controls, repeats, unit) = unsafe {
            let key = &self.0.Event.KeyEvent;
            (
                key.bKeyDown != 0,
                key.wVirtualKeyCode,
                key.dwControlKeyState,
                key.wRepeatCount,
                Utf16Unit(key.uChar.UnicodeChar),
            )
        };
        self.clear();
        // VK_PACKET can carry a literal NUL. Alt+numpad can deliver its
        // composed character on Alt release.
        if (unit.0 == 0 && key_code != 0xe7) || (!key_down && key_code != 0x12) {
            return Ok(None);
        }
        Ok(Some((key_code, controls, repeats, unit)))
    }

    #[allow(unsafe_code)]
    fn clear(&mut self) {
        if self.0.EventType == KEY_EVENT as u16 {
            // SAFETY: this is the UnicodeChar storage of a key event.
            unsafe {
                wipe(std::slice::from_mut(
                    &mut self.0.Event.KeyEvent.uChar.UnicodeChar,
                ))
            };
        }
    }
}

impl Drop for InputRecord {
    fn drop(&mut self) {
        self.clear();
    }
}

struct Utf16Unit(u16);

impl Utf16Unit {
    fn decode(&mut self, unit: u16) -> io::Result<Option<char>> {
        if self.0 == 0 && (0xd800..=0xdbff).contains(&unit) {
            self.0 = unit;
            return Ok(None);
        }
        let code = if self.0 != 0 {
            if !(0xdc00..=0xdfff).contains(&unit) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let code = 0x10000 + (u32::from(self.0 - 0xd800) << 10) + u32::from(unit - 0xdc00);
            wipe(std::slice::from_mut(&mut self.0));
            code
        } else {
            u32::from(unit)
        };
        char::from_u32(code)
            .map(Some)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
}

impl Drop for Utf16Unit {
    fn drop(&mut self) {
        wipe(std::slice::from_mut(&mut self.0));
    }
}

/// A decoded response that wipes its storage when dropped.
pub struct PrivateLine(Vec<u8>);

impl PrivateLine {
    #[allow(unsafe_code)]
    pub fn as_str(&self) -> &str {
        // SAFETY: every append encodes a char and pop removes a whole char.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }

    fn pop(&mut self) {
        if let Some((index, _)) = self.as_str().char_indices().next_back() {
            wipe(&mut self.0[index..]);
            self.0.truncate(index);
        }
    }

    fn push(&mut self, character: char, max_bytes: usize) -> io::Result<()> {
        let len = self
            .0
            .len()
            .checked_add(character.len_utf8())
            .filter(|len| *len <= max_bytes)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "terminal response exceeds its UTF-8 byte limit",
                )
            })?;
        if len > self.0.capacity() {
            let capacity = self.0.capacity().saturating_mul(2).min(max_bytes).max(len);
            let mut replacement = Vec::new();
            replacement
                .try_reserve_exact(capacity)
                .map_err(io::Error::other)?;
            replacement.extend_from_slice(&self.0);
            wipe(&mut self.0);
            self.0 = replacement;
        }
        let mut bytes = [0; 4];
        self.0
            .extend_from_slice(character.encode_utf8(&mut bytes).as_bytes());
        wipe(&mut bytes);
        Ok(())
    }
}

impl Drop for PrivateLine {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// A ConPTY session. Use independent synchronous input/output pipes. The
/// caller must drain the host-side output on another thread, or close its
/// read end before dropping the session; Windows can write during shutdown.
/// Drop worker jobs before closing the session.
pub struct Pseudoconsole {
    handle: HPCON,
    startup_pipes: RefCell<Option<[File; 2]>>,
}

impl Pseudoconsole {
    #[allow(unsafe_code)]
    pub fn new(columns: u32, rows: u32, input: File, output: File) -> io::Result<Self> {
        let size = dimensions(columns, rows)?;
        let mut console = 0;
        // SAFETY: both owned pipe Files and the writable HPCON stay live for
        // the call. Keep the Files through startup while ConPTY takes its copies.
        let status = unsafe {
            CreatePseudoConsole(
                size,
                input.as_raw_handle(),
                output.as_raw_handle(),
                0,
                &mut console,
            )
        };
        if status < 0 {
            return Err(io::Error::other(format!(
                "CreatePseudoConsole HRESULT {:#010x}",
                status as u32
            )));
        }
        Ok(Self {
            handle: console,
            startup_pipes: RefCell::new(Some([input, output])),
        })
    }

    pub(super) fn raw(&self) -> HPCON {
        self.handle
    }

    pub(super) fn release_startup_pipes(&self) {
        self.startup_pipes.borrow_mut().take();
    }
}

fn dimensions(columns: u32, rows: u32) -> io::Result<COORD> {
    let dimension = |value| {
        i16::try_from(value)
            .ok()
            .filter(|n| *n > 0)
            .ok_or(io::ErrorKind::InvalidInput)
    };
    Ok(COORD {
        X: dimension(columns)?,
        Y: dimension(rows)?,
    })
}

#[allow(unsafe_code)]
impl Drop for Pseudoconsole {
    fn drop(&mut self) {
        self.startup_pipes.get_mut().take();
        // SAFETY: this is the sole owner of the ConPTY handle.
        unsafe { ClosePseudoConsole(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_console_dimension_boundaries() {
        for value in [0, 1, 2, 32_766, 32_767, 32_768] {
            for (columns, rows) in [(value, 1), (1, value)] {
                let observed = dimensions(columns, rows).map(|d| (d.X, d.Y));
                let expected = (1..=32_767).contains(&value);
                println!(
                    "ConPTY {columns} columns × {rows} rows: expected valid={expected}, observed {observed:?}"
                );
                assert_eq!(observed.is_ok(), expected);
            }
        }
    }

    #[test]
    fn win_console_prompt_count_width() {
        let limit = u32::MAX as u64;
        for units in [limit - 1, limit, limit + 1] {
            let observed = prompt_count(units as usize);
            let expected = u32::try_from(units).ok();
            println!(
                "prompt write {units} UTF-16 units: expected {expected:?}, observed {observed:?}"
            );
            assert_eq!(observed.ok(), expected);
        }
    }

    #[test]
    fn win_console_exclusive_deadline() {
        let start = Instant::now();
        let deadline = start + std::time::Duration::from_nanos(1);
        for elapsed in [0, 1, 2] {
            let observed =
                console_deadline(start + std::time::Duration::from_nanos(elapsed), deadline);
            println!(
                "deadline 1 ns, elapsed {elapsed} ns: expected live={}, observed {observed:?}",
                elapsed == 0
            );
            assert_eq!(observed.is_ok(), elapsed == 0);
        }
    }

    #[test]
    fn win_console_utf8_limit_and_editing() {
        for unit in [
            0xd7ff, 0xd800, 0xd801, 0xdbfe, 0xdbff, 0xdc00, 0xdc01, 0xdffe, 0xdfff, 0xe000,
        ] {
            let mut first = Utf16Unit(0);
            let standalone = first.decode(unit);
            let mut high = Utf16Unit(0xd800);
            let following_high = high.decode(unit);
            let expected = match unit {
                0xd800..=0xdbff => "pending high surrogate",
                0xdc00..=0xdfff => "refuse low surrogate without high",
                _ => "decode scalar",
            };
            println!(
                "UTF-16 unit {unit:#06x}: expected {expected}, observed {standalone:?}; after high surrogate expected valid={}, observed {following_high:?}",
                (0xdc00..=0xdfff).contains(&unit)
            );
            assert_eq!(standalone.is_ok(), !(0xdc00..=0xdfff).contains(&unit));
            assert_eq!(
                matches!(standalone, Ok(None)),
                (0xd800..=0xdbff).contains(&unit)
            );
            assert_eq!(following_high.is_ok(), (0xdc00..=0xdfff).contains(&unit));
        }
        for (text, width) in [("", 0usize), ("x", 1), ("é", 2), ("€", 3), ("🦀", 4)] {
            let below = width.checked_sub(1);
            println!("{width} decoded UTF-8 bytes: checked predecessor {below:?}");
            for supply in below.into_iter().chain([width, width + 1]) {
                let mut line = PrivateLine(Vec::new());
                let observed = text.chars().try_for_each(|c| line.push(c, supply));
                println!(
                    "UTF-8 demand {width} bytes, capacity {supply} bytes: expected valid={}, observed {observed:?}",
                    supply >= width
                );
                assert_eq!(observed.is_ok(), supply >= width);
                if observed.is_ok() {
                    assert_eq!(line.as_str(), text);
                    assert!(line.push('a', width).is_err());
                    assert_eq!(line.as_str(), text, "refusal leaves the prior bytes intact");
                    line.push('a', width + 1).unwrap();
                    assert_eq!(line.as_str(), format!("{text}a"));
                    line.pop();
                    line.pop();
                    assert_eq!(line.as_str(), "");
                }
            }
        }
    }
}
