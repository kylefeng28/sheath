use brush_core::{ProfileLoadBehavior, RcLoadBehavior, Shell};
use std::process::ExitCode;

pub(super) const USAGE: &str = "usage: unpipe [--os OS] [--arch ARCH] [--json] [--inventory] [FILE | HTTPS_URL | --clipboard | -]";

pub async fn run_unpipe() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("unpipe: arguments must be UTF-8");
        return ExitCode::from(2);
    };
    match args.as_slice() {
        [flag] if matches!(flag.as_str(), "--help" | "-h") => {
            println!(
                "{USAGE}

Review a shell script without executing it. Reads piped stdin by default.
  -             Read stdin until EOF
  --clipboard   Read clipboard text once, without fetching URLs
  --json        Write one versioned JSON report to stdout without prompts
  --inventory   Include inferred filesystem paths
  --os OS       Simulate uname -s (e.g. linux or darwin)
  --arch ARCH   Simulate uname -m (e.g. x86_64, aarch64 or arm64)
  -- FILE       Review a filename beginning with a dash

Input must be UTF-8, at most 1 MiB. Stdin and clipboard text are never cached.
A successful review does not establish that a script is safe."
            );
            return ExitCode::SUCCESS;
        }
        [flag] if matches!(flag.as_str(), "--version" | "-V") => {
            println!("unpipe {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let request = match super::request(&args, true) {
        Ok(request) => request,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    match review(request).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("unpipe: {}", super::visible(&error));
            ExitCode::FAILURE
        }
    }
}

async fn review(request: super::Request<'_>) -> Result<(), String> {
    let shell = Shell::builder()
        .profile(ProfileLoadBehavior::Skip)
        .rc(RcLoadBehavior::Skip)
        .build()
        .await
        .map_err(|e| e.to_string())?;
    let report = super::render(&shell, request, None).await?;
    super::stdout(&report)
}
