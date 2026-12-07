use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

fn first_subcommand(args: &[std::ffi::OsString]) -> Option<String> {
    let mut skip_value = false;
    for arg in args {
        if skip_value {
            skip_value = false;
            continue;
        }
        if arg == "-c" {
            skip_value = true;
            continue;
        }
        return Some(arg.to_string_lossy().into_owned());
    }
    None
}

fn main() -> std::io::Result<()> {
    if std::env::var_os("GIT_SHIM_SETTLE").is_some() {
        return Ok(());
    }
    let executable = std::env::current_exe()?;
    let config = std::fs::read_to_string(executable.parent().unwrap().join("config"))?;
    let mut lines = config.lines();
    let mode = lines.next().unwrap_or("");
    let parameter = lines.next().unwrap_or("");
    let second_parameter = lines.next().unwrap_or("");
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let subcommand = first_subcommand(&args);
    if mode == "delay" {
        std::thread::sleep(Duration::from_millis(parameter.parse().unwrap()));
    }
    let batch = args.get(1).is_some_and(|arg| arg == "--batch-check");
    let input = if batch {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes)?;
        Some(bytes)
    } else {
        None
    };
    let cwd = std::env::current_dir()?;
    let hang = mode == "hang"
        || (mode == "hang-repo" && cwd.file_name().is_some_and(|name| name == parameter))
        || (mode == "hang-subcommand" && subcommand.as_deref() == Some(parameter))
        || (mode == "commit-then-hang-then-stall" && subcommand.as_deref() == Some(second_parameter))
        || (mode == "stall-ref-delete"
            && args.first().is_some_and(|arg| arg == "update-ref")
            && args.get(1).is_some_and(|arg| arg == "-d"))
        || (mode == "hang-oid"
            && (args.iter().any(|arg| arg == parameter)
                || input
                    .as_ref()
                    .is_some_and(|bytes| String::from_utf8_lossy(bytes).trim() == parameter)));
    if hang {
        if mode == "commit-then-hang-then-stall" && subcommand.as_deref() == Some(second_parameter)
        {
            std::fs::write(executable.parent().unwrap().join("stalled"), b"1")?;
        }
        if mode == "hang-subcommand" && subcommand.as_deref() == Some(parameter) {
            std::fs::write(executable.parent().unwrap().join("hung"), b"1")?;
        }
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(1);
    }
    if mode == "log-types" && batch {
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(parameter)?;
        writeln!(
            log,
            "{} {}",
            String::from_utf8_lossy(input.as_ref().unwrap()).trim(),
            cwd.file_name().unwrap().to_string_lossy()
        )?;
    }
    if mode == "log-subcommands" {
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(parameter)?;
        writeln!(log, "{}", subcommand.as_deref().unwrap_or(""))?;
    }
    let mut child = Command::new("git")
        .args(&args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    if let Some(bytes) = input {
        child.stdin.take().unwrap().write_all(&bytes)?;
    }
    let code = child.wait()?.code().unwrap_or(1);
    let commit_then_hang = (mode == "commit-then-hang" && subcommand.as_deref() == Some(parameter))
        || (mode == "commit-then-hang-then-stall" && subcommand.as_deref() == Some(parameter));
    if commit_then_hang && code == 0 {
        std::fs::write(executable.parent().unwrap().join("committed"), b"1")?;
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(1);
    }
    // A ref write that commits and then reports failure, the state a runner
    // that kills a child at its deadline cannot tell from a clean failure.
    let committed_then_failed = (mode == "fail-after-update-ref" || mode == "stall-ref-delete")
        && args.first().is_some_and(|arg| arg == "update-ref")
        && args.get(1).is_some_and(|arg| arg != "-d");
    if committed_then_failed && code == 0 {
        // Checkpoint for the test: the ref write really committed before the
        // reported failure, so a rollback assertion cannot pass vacuously.
        std::fs::write(executable.parent().unwrap().join("committed"), b"1")?;
    }
    std::process::exit(if committed_then_failed && code == 0 {
        1
    } else {
        code
    });
}
