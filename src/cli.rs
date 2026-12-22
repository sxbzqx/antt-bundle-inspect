use std::env;

pub struct CliArgs {
    pub path: String,
    pub filter: Option<String>,
    pub json: bool,
}

pub fn parse_args() -> Result<CliArgs, String> {
    let mut args = env::args().skip(1);
    let mut filter = None;
    let mut json = false;
    let mut path = None;

    while let Some(arg) = args.next() {
        if arg == "--part" {
            // --part is accepted but ignored for backwards compatibility.
            let _ = ();
        } else if arg == "--json" {
            json = true;
        } else if arg == "--filter" {
            let val = args
                .next()
                .ok_or_else(|| "--filter requires a substring argument".to_string())?;
            filter = Some(val);
        } else if let Some(val) = arg.strip_prefix("--filter=") {
            filter = Some(val.to_string());
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag: {arg}"));
        } else if path.is_none() {
            path = Some(arg);
        } else {
            return Err(format!("unexpected positional argument: {arg}"));
        }
    }

    Ok(CliArgs {
        path: path.unwrap_or_else(|| "/tmp/antt-export-controls".to_string()),
        filter,
        json,
    })
}
