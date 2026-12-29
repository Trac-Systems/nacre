//! Process and client-token checks for local named pipes.

use std::{
    io,
    mem::{size_of, size_of_val},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    ptr::null_mut,
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, RevertToSelf, TOKEN_QUERY,
        TOKEN_STATISTICS, TOKEN_USER, TokenStatistics, TokenUser,
    },
    Storage::FileSystem::SYNCHRONIZE,
    System::{
        Pipes::{
            GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
        },
        Threading::{
            GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
            PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
        },
    },
};

use super::{
    check,
    process::{ProcessIdentity, owned},
    security::denied,
};

#[derive(Clone, Copy)]
pub(super) enum End {
    Client,
    Server,
}

#[allow(unsafe_code)]
fn pipe_pid(pipe: BorrowedHandle<'_>, peer: End) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: The endpoint is borrowed and the PID output is writable.
    check(unsafe {
        match peer {
            End::Client => GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid),
            End::Server => GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid),
        }
    })?;
    if pid == 0 {
        return Err(denied("missing pipe peer process ID"));
    }
    Ok(pid)
}

#[allow(unsafe_code)]
fn process_token(process: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: The process is held through the call and the output is writable.
    check(unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) })?;
    owned(token)
}

#[allow(unsafe_code)]
fn self_process() -> BorrowedHandle<'static> {
    // SAFETY: The process pseudo-handle is always valid and is never closed.
    unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) }
}

#[allow(unsafe_code)]
fn thread_token() -> io::Result<Option<OwnedHandle>> {
    let mut token = null_mut();
    // SAFETY: The thread pseudo-handle is valid and the output is writable.
    // OpenAsSelf permits querying an identification-level token.
    let result = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    if result != 0 {
        return owned(token).map(Some);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_NO_TOKEN as i32) {
        Ok(None)
    } else {
        Err(error)
    }
}

struct TokenUserBuffer(Vec<usize>);

impl TokenUserBuffer {
    #[allow(unsafe_code)]
    fn query(token: BorrowedHandle<'_>) -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: This zero-length call queries the required allocation size.
        let result = unsafe {
            GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut bytes)
        };
        let error = io::Error::last_os_error();
        if result != 0 || bytes < size_of::<TOKEN_USER>() as u32 {
            return Err(denied("invalid TokenUser size"));
        }
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
        let mut data = vec![0_usize; (bytes as usize).div_ceil(size_of::<usize>())];
        // SAFETY: The allocation is aligned and covers the requested length.
        check(unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                data.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        })?;
        Ok(Self(data))
    }

    #[allow(unsafe_code)]
    fn sid(&self) -> PSID {
        // SAFETY: The successful TokenUser query populated the aligned header,
        // whose SID points into this live allocation.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    #[allow(unsafe_code)]
    fn matches(&self, sid: PSID) -> bool {
        // SAFETY: The caller holds the SID in a live token buffer or descriptor.
        !sid.is_null() && unsafe { EqualSid(self.sid(), sid) != 0 }
    }
}

#[allow(unsafe_code)]
fn token_logon(token: BorrowedHandle<'_>) -> io::Result<(u32, i32)> {
    let mut info = TOKEN_STATISTICS::default();
    let mut bytes = 0;
    // SAFETY: The token is borrowed and info has the required size and alignment.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenStatistics,
            (&mut info as *mut TOKEN_STATISTICS).cast(),
            size_of_val(&info) as u32,
            &mut bytes,
        )
    })?;
    Ok((
        info.AuthenticationId.LowPart,
        info.AuthenticationId.HighPart,
    ))
}

#[allow(unsafe_code)]
fn verify_pipe_owner(pipe: BorrowedHandle<'_>, owner: &TokenUserBuffer) -> io::Result<()> {
    use std::mem::offset_of;
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl,
        IsValidAcl, IsValidSid, SE_DACL_PROTECTED,
    };

    let mut sid = null_mut();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The pipe is borrowed and the descriptor outputs are writable.
    let code = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut sid,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let verify = || {
        if !owner.matches(sid) {
            return Err(denied("unexpected pipe owner"));
        }
        let (mut control, mut revision) = (0, 0);
        // SAFETY: GetSecurityInfo owns the backing descriptor through the
        // checks below. IsValidAcl validates the ACL before GetAce.
        unsafe {
            check(GetSecurityDescriptorControl(
                descriptor,
                &mut control,
                &mut revision,
            ))?;
            if control & SE_DACL_PROTECTED == 0
                || acl.is_null()
                || IsValidAcl(acl) == 0
                || (*acl).AceCount != 1
            {
                return Err(denied("unexpected pipe DACL"));
            }
            let mut raw = null_mut();
            check(GetAce(acl, 0, &mut raw))?;
            let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
            let sid_offset = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            let size = usize::from((*ace).Header.AceSize);
            // ACCESS_ALLOWED_ACE_TYPE in WinNT.h is zero.
            if (*ace).Header.AceType != 0
                || (*ace).Header.AceFlags != 0
                || size < sid_offset + 8
                || (*ace).Mask != super::pipe::SERVER_ACCESS
            {
                return Err(denied("unexpected pipe access entry"));
            }
            let inline = raw.cast::<u8>().add(sid_offset);
            let sid_size = 8 + 4 * usize::from(*inline.add(1));
            if size < sid_offset + sid_size
                || IsValidSid(inline.cast()) == 0
                || !owner.matches(inline.cast())
            {
                return Err(denied("unexpected SID in pipe DACL"));
            }
        }
        Ok(())
    };
    let result = verify();
    // SAFETY: GetSecurityInfo allocated the descriptor and checks are complete.
    unsafe { LocalFree(descriptor) };
    result
}

pub(super) fn require_process_thread() -> io::Result<()> {
    if thread_token()?.is_some() {
        return Err(denied("pipe operation on an impersonating thread"));
    }
    Ok(())
}

/// A live-checked peer process handle and its PID/creation-time pair. Use the
/// handle for subsequent process checks. The pipe checks establish local
/// transport identity. Application authorization and invoker evidence are
/// the consumer's responsibility. The API client PID is an observation of
/// the pipe opener. The kernel API supplies no process generation for that
/// observation, so it cannot establish a particular invoker by itself.
pub struct PeerProcess {
    process: OwnedHandle,
    identity: ProcessIdentity,
}

impl PeerProcess {
    #[allow(unsafe_code)]
    pub(super) fn current_identity() -> io::Result<ProcessIdentity> {
        ProcessIdentity::read(self_process())
    }

    #[allow(unsafe_code)]
    pub(super) fn capture(
        pipe: BorrowedHandle<'_>,
        end: End,
        expected: Option<ProcessIdentity>,
    ) -> io::Result<Self> {
        require_process_thread()?;
        let pid = pipe_pid(pipe, end)?;
        // SAFETY: OpenProcess returns a new noninheritable handle on success.
        let process =
            owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) })?;
        let identity = ProcessIdentity::read(process.as_handle())?;
        if expected.is_some_and(|expected| identity != expected) {
            return Err(denied("pipe peer process generation changed"));
        }
        let peer = Self { process, identity };
        peer.recheck(pipe, end)?;
        Ok(peer)
    }

    pub(super) fn recheck(&self, pipe: BorrowedHandle<'_>, end: End) -> io::Result<()> {
        self.check_live()?;
        if pipe_pid(pipe, end)? != self.identity.pid {
            return Err(denied("pipe peer process changed"));
        }
        let owner = process_token(self_process())?;
        let owner = TokenUserBuffer::query(owner.as_handle())?;
        let peer = process_token(self.process.as_handle())?;
        let peer = TokenUserBuffer::query(peer.as_handle())?;
        if !owner.matches(peer.sid()) {
            return Err(denied("different pipe peer SID"));
        }
        if matches!(end, End::Server) {
            verify_pipe_owner(pipe, &owner)?;
        }
        self.check_live()
    }

    pub fn identity(&self) -> ProcessIdentity {
        self.identity
    }

    pub fn handle(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }

    #[allow(unsafe_code)]
    pub fn check_live(&self) -> io::Result<()> {
        // SAFETY: The retained process handle has SYNCHRONIZE access.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(()),
            WAIT_OBJECT_0 => Err(denied("pipe peer process exited")),
            _ => Err(io::Error::last_os_error()),
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn verify_read(&self, pipe: BorrowedHandle<'_>) -> io::Result<()> {
        require_process_thread()?;
        self.recheck(pipe, End::Client)?;
        let primary = process_token(self.process.as_handle())?;
        let sid = TokenUserBuffer::query(primary.as_handle())?;
        let logon = token_logon(primary.as_handle())?;

        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                // SAFETY: The guard is used only on the impersonating thread.
                if unsafe { RevertToSelf() } == 0 {
                    std::process::abort();
                }
            }
        }

        // SAFETY: This is the server end and the caller completed a read.
        check(unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) })?;
        let revert = Revert;
        let result = (|| {
            let actual = thread_token()?.ok_or_else(|| denied("missing pipe client token"))?;
            let user = TokenUserBuffer::query(actual.as_handle())?;
            if !sid.matches(user.sid()) || token_logon(actual.as_handle())? != logon {
                return Err(denied("pipe read token differs from the client process"));
            }
            Ok(())
        })();
        drop(revert);
        result?;
        self.recheck(pipe, End::Client)
    }
}
