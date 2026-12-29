use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    num::NonZeroUsize,
    os::windows::io::{AsHandle, OwnedHandle},
    path::Path,
    process::Command,
    sync::{
        OnceLock,
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use nacre_host::{
    Request,
    windows::{
        console::Pseudoconsole,
        process::{ConsoleAttachment, InheritedHandle, JobBudget, JobProcess, Launch, job_budget},
    },
};

use super::{Error, Outcome, READY, Refusal, TRANSCRIPT_BYTES, WAIT, check_input};

#[derive(Clone, Copy)]
pub(crate) enum Attachment<'a> {
    Console { adapter: &'a Path, prompt: &'a str },
    Redirected { adapter: &'a Path },
    Detached,
}

fn pipe() -> io::Result<(File, File)> {
    let (reader, writer) = io::pipe()?;
    Ok((
        OwnedHandle::from(reader).into(),
        OwnedHandle::from(writer).into(),
    ))
}

fn reader<T: Send + 'static>(
    mut file: File,
    read: impl FnOnce(&mut File) -> Result<T, Error> + Send + 'static,
) -> Result<Receiver<Result<T, Error>>, Error> {
    let (send, receive) = mpsc::sync_channel(1);
    thread::Builder::new()
        .spawn(move || {
            let result = read(&mut file);
            drop(file);
            let _ = send.send(result);
        })
        .map_err(Error::Unavailable)?;
    Ok(receive)
}

fn receive<T>(output: &Receiver<T>, deadline: Instant) -> Result<T, Error> {
    output
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|error| match error {
            RecvTimeoutError::Timeout => Refusal::Timeout.into(),
            RecvTimeoutError::Disconnected => Refusal::Unavailable.into(),
        })
}

fn append(capture: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    capture
        .try_reserve(bytes.len())
        .map_err(|_| io::ErrorKind::OutOfMemory)
        .map_err(io::Error::from)?;
    capture.extend_from_slice(bytes);
    Ok(())
}

fn text(bytes: Vec<u8>) -> Result<String, Error> {
    String::from_utf8(bytes).map_err(|_| Refusal::InvalidUtf8.into())
}

fn output(reader: &mut File) -> Result<String, Error> {
    let mut buffer = [0; 4096];
    let mut capture = Vec::new();
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return text(capture);
        }
        append(&mut capture, &buffer[..count])?;
    }
}

fn display(
    reader: &mut impl Read,
    prompt: Option<String>,
    ready: mpsc::SyncSender<()>,
) -> Result<String, Error> {
    let mut buffer = [0; 4096];
    let mut capture = Vec::new();
    let mut prompt = prompt.as_deref().map(str::as_bytes);
    loop {
        let want = buffer.len().min(TRANSCRIPT_BYTES - capture.len() + 1);
        let count = reader.read(&mut buffer[..want])?;
        if count == 0 {
            return text(capture);
        }
        let previous = capture.len();
        if previous + count > TRANSCRIPT_BYTES {
            return Err(Refusal::TranscriptTooLong.into());
        }
        append(&mut capture, &buffer[..count])?;
        if let Some(marker) = prompt
            && capture[previous.saturating_sub(marker.len() - 1)..]
                .windows(marker.len())
                .any(|window| window == marker)
        {
            let _ = ready.send(());
            prompt = None;
        }
    }
}

fn await_prompt(ready: &Receiver<()>, child: &JobProcess, deadline: Instant) -> Result<(), Error> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(Refusal::Timeout.into());
        }
        match ready.recv_timeout(deadline.duration_since(now).min(Duration::from_millis(10))) {
            Ok(()) => return Ok(()),
            Err(RecvTimeoutError::Disconnected) => return Err(Refusal::PromptMissing.into()),
            Err(RecvTimeoutError::Timeout) => match child.wait(Instant::now(), None) {
                Ok(_) => return ready.try_recv().map_err(|_| Refusal::PromptMissing.into()),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                Err(error) => return Err(error.into()),
            },
        }
    }
}

fn wait(child: &JobProcess, deadline: Instant) -> Result<i64, Error> {
    let error = |error: io::Error| match error.kind() {
        io::ErrorKind::TimedOut => Refusal::Timeout.into(),
        _ => Error::Io(error),
    };
    let status = child.wait(deadline, None).map_err(error)?;
    child.wait_empty(deadline).map_err(error)?;
    Ok(i64::from(status as i32))
}

pub(crate) fn run(
    command: &Command,
    attachment: Attachment<'_>,
    answer: &[u8],
) -> Result<Outcome, Error> {
    exchange(command, attachment, answer, false)
}

#[allow(dead_code, reason = "Used by the interface request review fixtures.")]
pub(crate) fn run_approval(command: &Command, adapter: &Path) -> Result<Outcome, Error> {
    exchange(
        command,
        Attachment::Console {
            adapter,
            prompt: "Type yes to confirm. ",
        },
        b"yes\r",
        true,
    )
}

fn exchange(
    command: &Command,
    attachment: Attachment<'_>,
    answer: &[u8],
    allow_refusal: bool,
) -> Result<Outcome, Error> {
    check_input(answer)?;
    // Without a prompt there is no readiness signal, so such a run gets both
    // bounds from here.
    let ready_by = Instant::now() + READY;
    let (input, redirected_input) = pipe().map_err(Error::Unavailable)?;
    let (stdout, out) = pipe().map_err(Error::Unavailable)?;
    let (stderr, err) = pipe().map_err(Error::Unavailable)?;
    let handles = [
        InheritedHandle::duplicate(input.as_handle()).map_err(Error::Unavailable)?,
        InheritedHandle::duplicate(out.as_handle()).map_err(Error::Unavailable)?,
        InheritedHandle::duplicate(err.as_handle()).map_err(Error::Unavailable)?,
    ];

    let (ready, prompted) = mpsc::sync_channel(1);
    let (console, display_in, transcript) = match attachment {
        Attachment::Console { .. } | Attachment::Redirected { .. } => {
            let expected = match attachment {
                Attachment::Console { prompt, .. } => {
                    // ConPTY can represent the space after a prompt by moving
                    // its cursor. Keep the captured bytes and match the text.
                    let marker = prompt.trim_end_matches(' ');
                    if marker.is_empty() {
                        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
                    }
                    Some(marker.to_owned())
                }
                _ => None,
            };
            let (read, send) = pipe().map_err(Error::Unavailable)?;
            let (receive, write) = pipe().map_err(Error::Unavailable)?;
            let console = Pseudoconsole::new(240, 24, read, write).map_err(Error::Unavailable)?;
            let transcript = reader(receive, move |file| display(file, expected, ready))?;
            (Some(console), Some(send), Some(transcript))
        }
        Attachment::Detached => (None, None, None),
    };
    let stdout = reader(stdout, output)?;
    let stderr = reader(stderr, output)?;

    let subject = Path::new(command.get_program());
    let mut arguments = Vec::new();
    let executable = match attachment {
        Attachment::Console { adapter, .. } | Attachment::Redirected { adapter } => {
            let stdin = match attachment {
                Attachment::Console { .. } => "console",
                _ => "redirected",
            };
            arguments.extend([OsStr::new(stdin), subject.as_os_str()]);
            adapter
        }
        Attachment::Detached => subject,
    };
    arguments.extend(command.get_args());
    let environment: Vec<_> = command
        .get_envs()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();

    let mut launch = Launch::new(executable);
    launch.arguments = &arguments;
    launch.environment = &environment;
    launch.directory = command.get_current_dir();
    launch.standard = Some(handles.each_ref());
    launch.console = console
        .as_ref()
        .map_or(ConsoleAttachment::None, ConsoleAttachment::Pseudo);

    // Keep an independent account and leave headroom for the test runner and
    // ConPTY host. The fixture reserves one worker and a share of measured RAM.
    static BUDGET: OnceLock<JobBudget> = OnceLock::new();
    let available = nacre_host::available_memory().map_err(Error::Unavailable)?;
    let child = launch
        .create(
            BUDGET.get_or_init(|| job_budget(u64::MAX)),
            &Request {
                fixed_bytes: available / 2,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            },
        )
        .and_then(|child| child.resume())
        .map_err(Error::Unavailable)?;
    drop((handles, input, out, err));

    let exchanged: Result<(i64, Instant), Error> = (|| {
        let (mut writer, deadline) = if let Some(display_in) = &display_in
            && matches!(attachment, Attachment::Console { .. })
        {
            drop(redirected_input);
            match await_prompt(&prompted, &child, ready_by) {
                Err(Error::Refused(Refusal::PromptMissing)) if allow_refusal => {
                    let deadline = Instant::now() + WAIT;
                    let exit = wait(&child, deadline)?;
                    if exit != 0 {
                        return Ok((exit, deadline));
                    }
                    return Err(Refusal::PromptMissing.into());
                }
                result => result?,
            }
            (display_in.try_clone()?, Instant::now() + WAIT)
        } else {
            (redirected_input, ready_by + WAIT)
        };
        let answer = answer.to_vec();
        // Keep the ConPTY input endpoint alive through child exit. A blocked
        // write on its duplicate is released by session teardown.
        let (sent, written) = mpsc::sync_channel(1);
        thread::Builder::new().spawn(move || {
            let result = writer.write_all(&answer);
            drop(writer);
            let _ = sent.send(result);
        })?;
        let exit = wait(&child, deadline)?;
        let result = receive(&written, deadline)?;
        if matches!(attachment, Attachment::Console { .. }) {
            result?;
        }
        Ok((exit, deadline))
    })();

    let drained_by = match &exchanged {
        Ok((_, deadline)) => *deadline,
        Err(_) => {
            let cleanup = Instant::now() + WAIT;
            child
                .terminate_and_wait(1, cleanup)
                .map_err(Error::Unavailable)?;
            cleanup
        }
    };
    drop(child);
    drop(display_in);
    drop(console);
    let terminal = transcript
        .as_ref()
        .map(|stream| receive(stream, drained_by))
        .transpose()?
        .transpose()?
        .unwrap_or_default();
    let (exit, deadline) = exchanged?;
    Ok(Outcome {
        exit,
        stdout: receive(&stdout, deadline)??,
        stderr: receive(&stderr, deadline)??,
        terminal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_transcript_counts_bytes_across_reads() {
        for width in [TRANSCRIPT_BYTES - 1, TRANSCRIPT_BYTES, TRANSCRIPT_BYTES + 1] {
            let mut bytes = vec![b'x'; width];
            // The marker spans two of the display pump's reads.
            bytes[4094..4100].copy_from_slice(b"ready!");
            let (send, ready) = mpsc::sync_channel(1);
            let result = display(&mut bytes.as_slice(), Some("ready!".into()), send);
            assert_eq!(ready.try_recv(), Ok(()));
            if width > TRANSCRIPT_BYTES {
                assert!(matches!(
                    result,
                    Err(Error::Refused(Refusal::TranscriptTooLong))
                ));
            } else {
                assert_eq!(result.unwrap().as_bytes(), bytes);
            }
        }
        for width in [super::super::INPUT_BYTES - 1, super::super::INPUT_BYTES] {
            assert!(check_input(&vec![b'x'; width]).is_ok());
        }
    }
}
