use std::{collections::VecDeque, io, time::Instant};
pub trait Runner: Send + Sync {
    fn run(&self, program: &str, args: &[&str], deadline: Instant) -> io::Result<String>;
    /// Capture a complete bounded snapshot, rejecting truncation.
    fn run_bounded(
        &self,
        program: &str,
        args: &[&str],
        deadline: Instant,
        limit: usize,
    ) -> io::Result<String> {
        let output = self.run(program, args, deadline)?;
        if output.len() > limit {
            return Err(io::Error::other("command output exceeds limit"));
        }
        Ok(output)
    }
    fn run_input(&self, _: &str, _: &[&str], _: &[u8], _: Instant) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Run with stdin and capture stderr even when the command exits nonzero,
    /// so the caller can classify the rejection. Only for tools whose stderr
    /// carries diagnostics, never secrets.
    fn run_input_diagnostic(
        &self,
        _: &str,
        _: &[&str],
        _: &[u8],
        _: Instant,
    ) -> io::Result<Diagnostic> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Return the most recent complete log lines within the byte budget.
    fn run_tail(
        &self,
        program: &str,
        args: &[&str],
        deadline: Instant,
        limit: usize,
    ) -> io::Result<String> {
        let raw = self.run(program, args, deadline)?;
        if raw.len() <= limit {
            return Ok(raw);
        }
        let mut bytes = Capture::new(limit, true);
        bytes.push(raw.as_bytes())?;
        bytes.finish()
    }
}
pub struct System;

/// Output of a command that may reject its input. `success` is false when the
/// child exited nonzero; `stderr` explains why.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Diagnostic {
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

#[derive(Debug)]
struct CommandExit {
    program: String,
    status: std::process::ExitStatus,
}

impl std::fmt::Display for CommandExit {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{} {}", self.program, self.status)
    }
}

impl std::error::Error for CommandExit {}

/// The child itself reported failure. An interrupted wait or lost output
/// is not evidence that the requested command completed.
pub fn reported_failure(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<CommandExit>())
        .is_some_and(|exit| exit.status.code().is_some())
}

/// iptables exits 2 when it does not understand an argument. KeeneticOS ships
/// iptables 1.4.21, which rejects `-w N` and accepts only bare `-w`, so callers
/// retry the same command with a weaker wait flag instead of failing.
pub fn rejected_arguments(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<CommandExit>())
        .is_some_and(|exit| exit.status.code() == Some(2))
}

/// iptables-restore 1.4.21 exits 4 while another xtables user holds the lock.
pub fn xtables_lock_contention(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<CommandExit>())
        .is_some_and(|exit| exit.status.code() == Some(4))
}

fn xtables_lock_text(stderr: &str) -> bool {
    let text = stderr.to_ascii_lowercase();
    text.contains("xtables lock") || text.contains("another app is currently holding")
}

const XTABLES_LOCK_RETRIES: usize = 20;
const XTABLES_LOCK_DELAY: std::time::Duration = std::time::Duration::from_millis(150);

fn xtables_retry_delay(attempt: usize, deadline: Instant) -> Option<std::time::Duration> {
    let now = Instant::now();
    if attempt + 1 >= XTABLES_LOCK_RETRIES || now >= deadline {
        return None;
    }
    let delay = XTABLES_LOCK_DELAY.min(deadline.saturating_duration_since(now));
    (!delay.is_zero()).then_some(delay)
}

#[cfg(target_os = "linux")]
fn has_keenetic_entware_shell(root: &std::path::Path) -> bool {
    root.join("bin/ndmc").is_file() && root.join("opt/bin/sh").is_file()
}

#[cfg(target_os = "linux")]
fn command(program: &str) -> std::process::Command {
    use std::os::unix::process::CommandExt;
    // Keenetic's firmware shell drops the positional arguments to sh -c.
    // Use the Entware shell without changing how other tools are resolved.
    let executable = if program == "sh" && has_keenetic_entware_shell(std::path::Path::new("/")) {
        "/opt/bin/sh"
    } else {
        program
    };
    let mut cmd = std::process::Command::new(executable);
    if program == "/opt/libexec/ip-full" {
        // Entware's iproute2 dispatches on argv[0], even for "rule show".
        cmd.arg0("ip");
    }
    cmd
}
#[cfg(not(target_os = "linux"))]
impl Runner for System {
    fn run(&self, _: &str, _: &[&str], _: Instant) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
#[cfg(target_os = "linux")]
impl Runner for System {
    fn run_input(
        &self,
        program: &str,
        args: &[&str],
        input: &[u8],
        deadline: Instant,
    ) -> io::Result<String> {
        use std::io::{Seek, Write};
        let mut attempt = 0;
        let mut lock_error = None;
        loop {
            let mut file = tempfile::tempfile()?;
            file.write_all(input)?;
            file.rewind()?;
            match output_with_file(command(program).args(args), file, deadline, 4 << 20) {
                Err(error) if xtables_lock_contention(&error) => {
                    let Some(delay) = xtables_retry_delay(attempt, deadline) else {
                        return Err(lock_error.unwrap_or(error));
                    };
                    lock_error = Some(error);
                    attempt += 1;
                    std::thread::sleep(delay);
                }
                Err(error) if error.kind() == io::ErrorKind::TimedOut && lock_error.is_some() => {
                    return Err(lock_error.unwrap());
                }
                result => return result,
            }
        }
    }
    fn run_input_diagnostic(
        &self,
        program: &str,
        args: &[&str],
        input: &[u8],
        deadline: Instant,
    ) -> io::Result<Diagnostic> {
        use std::io::{Seek, Write};
        let mut attempt = 0;
        let mut lock_output = None;
        loop {
            let mut file = tempfile::tempfile()?;
            file.write_all(input)?;
            file.rewind()?;
            let output = match output_with_file_diagnostic(
                command(program).args(args),
                file,
                deadline,
                4 << 20,
            ) {
                Ok(output) => output,
                Err(error) if error.kind() == io::ErrorKind::TimedOut && lock_output.is_some() => {
                    return Ok(lock_output.unwrap());
                }
                Err(error) => return Err(error),
            };
            if !output.success && xtables_lock_text(&output.stderr) {
                let Some(delay) = xtables_retry_delay(attempt, deadline) else {
                    return Ok(lock_output.unwrap_or(output));
                };
                lock_output = Some(output);
                attempt += 1;
                std::thread::sleep(delay);
            } else {
                return Ok(output);
            }
        }
    }
    fn run(&self, program: &str, args: &[&str], deadline: Instant) -> io::Result<String> {
        // A weak MIPS router can need more than 8 s per iptables call; the
        // caller's own deadline still bounds it.
        let deadline = deadline.min(Instant::now() + std::time::Duration::from_secs(20));
        let xtables = matches!(
            program.rsplit('/').next(),
            Some("iptables" | "ip6tables" | "iptables-legacy" | "ip6tables-legacy")
        );
        if !xtables {
            return self.run_bounded(program, args, deadline, 4 << 20);
        }
        let mut attempt = 0;
        let mut lock_error = None;
        loop {
            match self.run_bounded(program, args, deadline, 4 << 20) {
                Err(error) if xtables_lock_contention(&error) => {
                    let Some(delay) = xtables_retry_delay(attempt, deadline) else {
                        return Err(lock_error.unwrap_or(error));
                    };
                    lock_error = Some(error);
                    attempt += 1;
                    std::thread::sleep(delay);
                }
                Err(error) if error.kind() == io::ErrorKind::TimedOut && lock_error.is_some() => {
                    return Err(lock_error.unwrap());
                }
                result => return result,
            }
        }
    }
    fn run_bounded(
        &self,
        program: &str,
        args: &[&str],
        deadline: Instant,
        limit: usize,
    ) -> io::Result<String> {
        output(command(program).args(args), deadline, limit)
    }
    fn run_tail(
        &self,
        program: &str,
        args: &[&str],
        deadline: Instant,
        limit: usize,
    ) -> io::Result<String> {
        capture(
            command(program).args(args),
            deadline,
            Capture::new(limit, true),
            std::process::Stdio::null(),
        )
    }
}
struct Capture {
    bytes: VecDeque<u8>,
    limit: usize,
    tail: bool,
    discarded: bool,
}
impl Capture {
    fn new(limit: usize, tail: bool) -> Self {
        Self {
            bytes: VecDeque::new(),
            limit,
            tail,
            discarded: false,
        }
    }
    fn push(&mut self, chunk: &[u8]) -> io::Result<()> {
        let excess = chunk.len().saturating_sub(self.limit - self.bytes.len());
        if excess > 0 && !self.tail {
            return Err(io::Error::other("command output exceeds configured limit"));
        }
        self.discarded |= excess > 0;
        let removed = excess.min(self.bytes.len());
        self.bytes.drain(..removed);
        self.bytes.extend(&chunk[excess - removed..]);
        Ok(())
    }
    fn finish(mut self) -> io::Result<String> {
        if self.discarded {
            let skip = self
                .bytes
                .iter()
                .position(|b| *b == b'\n')
                .map_or(self.bytes.len(), |i| i + 1);
            self.bytes.drain(..skip);
        }
        let mut s = String::from_utf8(Vec::from(self.bytes))
            .map_err(|_| io::Error::other("invalid command output encoding"))?;
        if !self.tail {
            s.truncate(s.trim_end().len());
            let start = s.len() - s.trim_start().len();
            s.drain(..start);
        }
        Ok(s)
    }
}
/// Capture bounded stdout and discard stderr (which may include credentials).
#[cfg(target_os = "linux")]
pub fn output(
    cmd: &mut std::process::Command,
    deadline: Instant,
    limit: usize,
) -> io::Result<String> {
    capture(
        cmd,
        deadline,
        Capture::new(limit, false),
        std::process::Stdio::null(),
    )
}
/// Stream a prepared file through stdin without placing its contents in argv.
#[cfg(target_os = "linux")]
pub fn output_with_file(
    cmd: &mut std::process::Command,
    input: std::fs::File,
    deadline: Instant,
    limit: usize,
) -> io::Result<String> {
    capture(cmd, deadline, Capture::new(limit, false), input.into())
}
#[cfg(target_os = "linux")]
fn capture(
    cmd: &mut std::process::Command,
    deadline: Instant,
    data: Capture,
    input: std::process::Stdio,
) -> io::Result<String> {
    use std::process::Stdio;
    let program = cmd.get_program().to_string_lossy().into_owned();
    let (output, status) = capture_status(cmd, deadline, data, input, Stdio::null())?;
    if !status.success() {
        // A rejected command's exit status outranks any output issue.
        return Err(io::Error::other(CommandExit { program, status }));
    }
    output
}

/// Run a command with its stderr kept in a temp file, returning stdout, stderr
/// and the exit status even when the command rejects its input.
#[cfg(target_os = "linux")]
fn output_with_file_diagnostic(
    cmd: &mut std::process::Command,
    input: std::fs::File,
    deadline: Instant,
    limit: usize,
) -> io::Result<Diagnostic> {
    use std::{
        io::{Read, Seek, SeekFrom},
        process::Stdio,
    };
    let errors = tempfile::tempfile()?;
    let mut reader = errors.try_clone()?;
    let (stdout, status) = capture_status(
        cmd,
        deadline,
        Capture::new(limit, false),
        input.into(),
        Stdio::from(errors),
    )?;
    // The tool's diagnostics are a few lines; keep a hard bound on them.
    reader.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    reader.take(64 << 10).read_to_end(&mut bytes)?;
    Ok(Diagnostic {
        stdout: stdout?,
        stderr: String::from_utf8_lossy(&bytes).into_owned(),
        success: status.success(),
    })
}

#[cfg(target_os = "linux")]
fn capture_status(
    cmd: &mut std::process::Command,
    deadline: Instant,
    mut data: Capture,
    input: std::process::Stdio,
    stderr: std::process::Stdio,
) -> io::Result<(io::Result<String>, std::process::ExitStatus)> {
    use std::{
        io::Read,
        os::unix::{io::AsRawFd, process::CommandExt},
        process::Stdio,
        thread,
        time::Duration,
    };
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut child = cmd
        .process_group(0)
        .stdin(input)
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()?;
    let mut output = child.stdout.take().expect("piped stdout");
    let fd = output.as_raw_fd();
    let mut reaped = false;
    let result = (|| {
        // The pipe belongs to this child and has no competing readers.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0; 8192];
        loop {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match output.read(&mut buf) {
                Ok(0) => {
                    if let Some(status) = child.try_wait()? {
                        reaped = true;
                        return Ok((data.finish(), status));
                    }
                }
                Ok(n) => {
                    data.push(&buf[..n])?;
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() && !reaped {
        // Kill only the dedicated process group, including descendants holding the pipe.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn ring_retains_only_complete_utf8_log_lines_with_bounded_memory() {
        let input = "old contents\n сетевая запись\n valid\nmore\nlatest\n";
        for limit in [0, 1, 8, 16, 32, 64] {
            for width in [1, 2, 9, 40, 128] {
                let mut cap = Capture::new(limit, true);
                for chunk in input.as_bytes().chunks(width) {
                    cap.push(chunk).unwrap();
                    assert!(cap.bytes.len() <= limit);
                }
                let expect = if input.len() <= limit {
                    input
                } else {
                    let bytes = &input.as_bytes()[input.len() - limit..];
                    bytes
                        .iter()
                        .position(|b| *b == b'\n')
                        .map(|i| std::str::from_utf8(&bytes[i + 1..]).unwrap())
                        .unwrap_or("")
                };
                assert_eq!(cap.finish().unwrap(), expect);
            }
        }
        let mut strict = Capture::new(4, false);
        strict.push(b"test").unwrap();
        assert!(strict.push(b"more").is_err());
        assert_eq!(strict.finish().unwrap(), "test");
    }
    #[test]
    fn runner_obeys_deadlines_on_supported_platforms() {
        let deadline = Instant::now() + Duration::from_secs(1);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(System.run("printf", &["test"], deadline).unwrap(), "test");
            assert_eq!(
                System
                    .run("sleep", &["5"], Instant::now() + Duration::from_millis(80))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            System.run("fixture", &[], deadline).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn diagnostic_keeps_stderr_and_status_of_a_rejected_command() {
        let out = System
            .run_input_diagnostic(
                "sh",
                &["-c", "cat; echo rejected >&2; exit 3"],
                b"input",
                Instant::now() + Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(out.stdout, "input");
        assert!(out.stderr.contains("rejected"), "{}", out.stderr);
        assert!(!out.success);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_input_is_read_from_the_file_and_stdout_is_bounded() {
        let run = |limit| {
            output_with_file(
                std::process::Command::new("head").args(["-c", "4"]),
                std::fs::File::open("/dev/zero").unwrap(),
                Instant::now() + Duration::from_secs(3),
                limit,
            )
        };
        assert_eq!(run(4).unwrap().as_bytes(), [0; 4]);
        assert!(run(3).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn input_retries_xtables_lock_contention_once() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("locked");
        let script = format!(
            "if [ ! -f '{}' ]; then touch '{}'; exit 4; fi; cat",
            marker.display(),
            marker.display()
        );
        let output = System
            .run_input(
                "sh",
                &["-c", &script],
                b"route input",
                Instant::now() + Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(output, "route input");
        assert!(marker.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn input_retries_respect_the_deadline_and_other_errors_are_immediate() {
        let started = Instant::now();
        let err = System
            .run_input(
                "sh",
                &["-c", "exit 4"],
                b"x",
                Instant::now() + Duration::from_millis(80),
            )
            .unwrap_err();
        assert!(xtables_lock_contention(&err), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));

        let started = Instant::now();
        let err = System
            .run_input(
                "sh",
                &["-c", "exit 3"],
                b"x",
                Instant::now() + Duration::from_secs(3),
            )
            .unwrap_err();
        assert!(!xtables_lock_contention(&err), "{err}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn diagnostic_retries_xtables_lock_text_once() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("locked");
        let script = format!(
            "if [ ! -f '{}' ]; then touch '{}'; echo 'Another app is currently holding the xtables lock' >&2; exit 4; fi; cat",
            marker.display(),
            marker.display()
        );
        let output = System
            .run_input_diagnostic(
                "sh",
                &["-c", &script],
                b"input",
                Instant::now() + Duration::from_secs(3),
            )
            .unwrap();
        assert!(output.success);
        assert_eq!(output.stdout, "input");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn run_retries_xtables_lock_only_for_iptables_programs() {
        use std::os::unix::fs::PermissionsExt;
        let fake = |name: &str, body: &str| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            (dir, path)
        };
        let (_dir, script) = fake(
            "iptables",
            "if [ ! -f \"$0.locked\" ]; then touch \"$0.locked\"; exit 4; fi; echo ok",
        );
        let output = System
            .run(
                script.to_str().unwrap(),
                &[],
                Instant::now() + Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(output.trim(), "ok");
        assert!(script.parent().unwrap().join("iptables.locked").exists());

        let (_dir, script) = fake("ipset", "echo x >> \"$0.count\"; exit 4");
        let started = Instant::now();
        let err = System
            .run(
                script.to_str().unwrap(),
                &[],
                Instant::now() + Duration::from_secs(3),
            )
            .unwrap_err();
        assert!(xtables_lock_contention(&err), "{err}");
        assert!(started.elapsed() < Duration::from_secs(1));
        let attempts =
            std::fs::read_to_string(script.parent().unwrap().join("ipset.count")).unwrap();
        assert_eq!(attempts.matches('x').count(), 1, "no retry for {attempts}");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn entware_shell_selection_requires_keenetic_and_an_installed_shell() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        std::fs::create_dir(path.join("bin")).unwrap();
        std::fs::create_dir_all(path.join("opt/bin")).unwrap();
        std::fs::write(path.join("opt/bin/sh"), "shell").unwrap();
        assert!(!has_keenetic_entware_shell(path));
        std::fs::write(path.join("bin/ndmc"), "ndmc").unwrap();
        assert!(has_keenetic_entware_shell(path));
        std::fs::remove_file(path.join("opt/bin/sh")).unwrap();
        assert!(!has_keenetic_entware_shell(path));
    }
}
