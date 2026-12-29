use std::{
    fs::OpenOptions,
    io::{self, IsTerminal, Write},
    os::windows::fs::OpenOptionsExt,
};

fn main() -> io::Result<()> {
    assert!(io::stdin().is_terminal());
    assert!(!io::stdout().is_terminal() && !io::stderr().is_terminal());
    const FILE_SHARE_READ_WRITE: u32 = 3;
    let mut display = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ_WRITE)
        .open("CONOUT$")?;
    display.write_all(b"Confirm: ")?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    assert_eq!(
        answer
            .strip_suffix("\r\n")
            .or_else(|| answer.strip_suffix('\n')),
        Some("fixture-answer")
    );
    io::stdout().write_all(b"confirmed\n")?;
    io::stderr().write_all(b"diagnostic\n")
}
