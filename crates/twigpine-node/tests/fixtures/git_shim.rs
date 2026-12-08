use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

fn main() -> std::io::Result<()> {
    let executable = std::env::current_exe()?;
    let directory = executable.parent().unwrap();
    let config = std::fs::read_to_string(directory.join("config"))?;
    let (mode, parameter) = config.split_once('\n').unwrap_or((&config, ""));
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let batch = args.get(1).is_some_and(|arg| arg == "--batch-check");
    let input = if batch {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes)?;
        Some(bytes)
    } else {
        None
    };
    if mode == "gate-type" && batch {
        std::fs::write(directory.join("entered"), b"")?;
        let release = directory.join("release");
        while !release.try_exists()? {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let hang_oid = mode == "hang-oid"
        && (args.iter().any(|arg| arg == parameter)
            || input
                .as_ref()
                .is_some_and(|bytes| String::from_utf8_lossy(bytes).trim() == parameter));
    if hang_oid {
        std::fs::write(directory.join("hung"), b"")?;
    }
    let cwd = std::env::current_dir()?;
    let hang = mode == "hang"
        || hang_oid
        || (mode == "hang-repo" && cwd.file_name().is_some_and(|name| name == parameter))
        || (mode == "stall-ref-delete"
            && args.first().is_some_and(|arg| arg == "update-ref")
            && args.get(1).is_some_and(|arg| arg == "-d"));
    if hang {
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
