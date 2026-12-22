use std::collections::BTreeMap;
use crate::sha256::{sha256, hex_encode};
use crate::cli::CliArgs;

pub const EXPECTED_MAGIC: &str = "antt stored items 2";

pub struct Cursor<'a> {
    pub buf: &'a [u8],
    pub at: usize,
}

impl<'a> Cursor<'a> {
    pub fn u8(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.at).ok_or("EOF u8")?;
        self.at += 1;
        Ok(b)
    }
    pub fn u32(&mut self) -> Result<u32, String> {
        let s = self.buf.get(self.at..self.at + 4).ok_or("EOF u32")?;
        self.at += 4;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, String> {
        let s = self.buf.get(self.at..self.at + 8).ok_or("EOF u64")?;
        self.at += 8;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .at
            .checked_add(n)
            .ok_or_else(|| "EOF take".to_string())?;
        let s = self.buf.get(self.at..end).ok_or("EOF take")?;
        self.at = end;
        Ok(s)
    }
    pub fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = usize::try_from(self.u64()?).map_err(|_| "length overflow".to_string())?;
        self.take(n)
    }
    pub fn str(&mut self) -> Result<String, String> {
        let b = self.bytes()?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }
}

pub fn parse_beside(bytes: &[u8], number: u32, name: &str) -> Result<(u32, Vec<u32>), String> {
    let mut b = Cursor { buf: bytes, at: 0 };
    let arity = b.u32()?;
    for _ in 0..arity {
        let _ = b.str()?;
    }
    let mention_count = b.u32()? as usize;
    let mut mentions = Vec::with_capacity(mention_count);
    for _ in 0..mention_count {
        let m = b.u32()?;
        if m >= number {
            return Err(format!("item {number} ({name}): invalid mention {m}"));
        }
        mentions.push(m);
    }
    Ok((arity, mentions))
}

#[derive(Debug)]
pub struct NonCheckedItem {
    pub number: u32,
    pub kind: u8,
    pub admission: u8,
    pub name: String,
    pub mentions: Vec<u32>,
}

#[derive(Debug)]
pub struct InspectSummary {
    pub magic: String,
    pub build: String,
    pub made_by_last: String,
    pub clean: u8,
    pub count: u32,
    pub header_at: usize,
    pub total_bytes: usize,
    pub bundle_sha256: String,
    pub verified_messages: usize,
    pub by_kind: BTreeMap<u8, usize>,
    pub by_adm: BTreeMap<u8, usize>,
    pub non_checked: Vec<NonCheckedItem>,
}

pub fn validate_magic(magic: &str) -> Result<(), String> {
    if magic != EXPECTED_MAGIC {
        return Err(format!(
            "unsupported bundle format: {magic:?} (expected {EXPECTED_MAGIC:?})"
        ));
    }
    Ok(())
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn error_receipt_json(cli: &CliArgs, err_msg: &str, data: &[u8], git_rev: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema_version\": ");
    out.push_str(&json_escape("antt-inspect-receipt/v1"));
    out.push_str(",\n");
    out.push_str("  \"inspector\": {\n");
    out.push_str("    \"name\": \"antt-bundle-inspect\",\n");
    match git_rev {
        Some(rev) => {
            out.push_str(&format!(
                "    \"version\": {},\n",
                json_escape(env!("CARGO_PKG_VERSION"))
            ));
            out.push_str(&format!(
                "    \"git_rev\": {}\n",
                json_escape(rev)
            ));
        }
        None => {
            out.push_str(&format!(
                "    \"version\": {}\n",
                json_escape(env!("CARGO_PKG_VERSION"))
            ));
        }
    }
    out.push_str("  },\n");
    out.push_str("  \"bundle\": {\n");
    out.push_str("    \"path\": ");
    out.push_str(&json_escape(&cli.path));
    out.push_str(",\n");
    out.push_str("    \"sha256\": ");
    out.push_str(&json_escape(&hex_encode(&sha256(data))));
    out.push_str(",\n");
    out.push_str("    \"size_bytes\": ");
    out.push_str(&data.len().to_string());
    out.push_str("\n  },\n");
    out.push_str("  \"structure_valid\": false,\n");
    out.push_str(&format!("  \"error\": {},\n", json_escape(err_msg)));
    out.push_str("  \"not_checker_replay\": true\n");
    out.push_str("}\n");
    out
}

pub fn map_json(map: &BTreeMap<u8, usize>) -> String {
    let mut parts = Vec::with_capacity(map.len());
    for (k, v) in map {
        parts.push(format!("{}:{}", json_escape(&k.to_string()), v));
    }
    format!("{{{}}}", parts.join(","))
}

pub fn receipt_json(
    cli: &CliArgs,
    summary: &InspectSummary,
    git_rev: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema_version\": ");
    out.push_str(&json_escape("antt-inspect-receipt/v1"));
    out.push_str(",\n");
    out.push_str("  \"inspector\": {\n");
    out.push_str("    \"name\": \"antt-bundle-inspect\",\n");
    match git_rev {
        Some(rev) => {
            out.push_str(&format!(
                "    \"version\": {},\n",
                json_escape(env!("CARGO_PKG_VERSION"))
            ));
            out.push_str(&format!(
                "    \"git_rev\": {}\n",
                json_escape(rev)
            ));
        }
        None => {
            out.push_str(&format!(
                "    \"version\": {}\n",
                json_escape(env!("CARGO_PKG_VERSION"))
            ));
        }
    }
    out.push_str("  },\n");
    out.push_str("  \"bundle\": {\n");
    out.push_str("    \"path\": ");
    out.push_str(&json_escape(&cli.path));
    out.push_str(",\n");
    out.push_str("    \"sha256\": ");
    out.push_str(&json_escape(&summary.bundle_sha256));
    out.push_str(",\n");
    out.push_str("    \"size_bytes\": ");
    out.push_str(&summary.total_bytes.to_string());
    out.push_str(",\n");
    out.push_str("    \"header_at\": ");
    out.push_str(&summary.header_at.to_string());
    out.push_str(",\n");
    out.push_str("    \"magic\": ");
    out.push_str(&json_escape(&summary.magic));
    out.push_str(",\n");
    out.push_str("    \"clean\": ");
    out.push_str(&summary.clean.to_string());
    out.push_str(",\n");
    out.push_str("    \"item_count\": ");
    out.push_str(&summary.count.to_string());
    out.push_str("\n  },\n");
    out.push_str("  \"structure_valid\": true,\n");
    out.push_str("  \"verification\": {\n");
    out.push_str("    \"checked_message_digests\": ");
    out.push_str(&summary.verified_messages.to_string());
    out.push_str(",\n");
    out.push_str("    \"by_kind\": ");
    out.push_str(&map_json(&summary.by_kind));
    out.push_str(",\n");
    out.push_str("    \"by_admission\": ");
    out.push_str(&map_json(&summary.by_adm));
    out.push_str("\n  },\n");
    out.push_str("  \"non_checked_items\": [\n");
    let n = summary.non_checked.len();
    for (i, item) in summary.non_checked.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"number\": ");
        out.push_str(&item.number.to_string());
        out.push_str(",\n");
        out.push_str("      \"kind\": ");
        out.push_str(&item.kind.to_string());
        out.push_str(",\n");
        out.push_str("      \"admission\": ");
        out.push_str(&item.admission.to_string());
        out.push_str(",\n");
        out.push_str("      \"name\": ");
        out.push_str(&json_escape(&item.name));
        out.push_str(",\n");
        out.push_str("      \"mentions\": [");
        let mentions: Vec<String> = item
            .mentions
            .iter()
            .map(|m| m.to_string())
            .collect();
        out.push_str(&mentions.join(", "));
        out.push_str("]\n");
        out.push_str("    }");
        if i + 1 < n {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ],\n");
    out.push_str("  \"not_checker_replay\": true\n");
    out.push_str("}\n");
    out
}

pub fn inspect_bundle_internal(
    data: &[u8],
    cli: &CliArgs,
    emit_stdout: bool,
) -> Result<InspectSummary, String> {
    let mut c = Cursor { buf: data, at: 0 };

    let magic = c.str()?;
    validate_magic(&magic)?;

    let build = c.str()?;
    let made_by = c.str()?;
    let clean = c.u8()?;
    let count = c.u32()?;

    let mut summary = InspectSummary {
        magic,
        build,
        made_by_last: made_by.lines().last().unwrap_or("").to_string(),
        clean,
        count,
        header_at: c.at,
        total_bytes: data.len(),
        bundle_sha256: hex_encode(&sha256(data)),
        verified_messages: 0,
        by_kind: BTreeMap::new(),
        by_adm: BTreeMap::new(),
        non_checked: Vec::new(),
    };

    if emit_stdout && !cli.json {
        println!(
            "magic={:?} clean={} count={} header_at={}/{}",
            summary.magic, summary.clean, summary.count, summary.header_at, summary.total_bytes
        );
        println!("build={}", summary.build);
        println!("made_by_last={:?}", summary.made_by_last);
    }

    let mut names: Vec<String> = Vec::with_capacity(count as usize);

    for number in 0..count {
        let kind = c.u8()?;
        let name = c.str()?;
        let place = c.u32()?;
        let admission = c.u8()?;
        if place != number {
            return Err(format!("item {number} ({name}): place={place}"));
        }
        *summary.by_kind.entry(kind).or_default() += 1;
        *summary.by_adm.entry(admission).or_default() += 1;
        names.push(name.clone());

        if admission == 4 {
            let _digest = c.take(32)?;
            let empty = c.bytes()?;
            if !empty.is_empty() {
                return Err(format!("item {number} ({name}): non-empty admission=4 payload"));
            }
            summary.non_checked.push(NonCheckedItem {
                number,
                kind,
                admission,
                name,
                mentions: Vec::new(),
            });
            continue;
        }

        let msg_count = match kind {
            1 => 2usize,
            2 | 3 => 1usize,
            other => return Err(format!("item {number} ({name}): unknown kind {other}")),
        };

        let mut msg_sizes = Vec::with_capacity(msg_count);
        for msg_idx in 0..msg_count {
            let expected_digest = c.take(32)?;
            let payload = c.bytes()?;
            let actual_digest = sha256(payload);
            if actual_digest.as_slice() != expected_digest {
                return Err(format!(
                    "item {number} ({name}) msg {msg_idx}: SHA-256 mismatch"
                ));
            }
            summary.verified_messages += 1;
            msg_sizes.push(payload.len());
        }

        let beside_bytes = c.bytes()?;
        let (arity, mentions) = parse_beside(beside_bytes, number, &name)?;

        if admission != 1 {
            summary.non_checked.push(NonCheckedItem {
                number,
                kind,
                admission,
                name: name.clone(),
                mentions: mentions.clone(),
            });
        }

        let matches_filter = match &cli.filter {
            Some(pat) => name.contains(pat),
            None => number < 10 || name.contains("control") || name.contains("hole"),
        };

        if emit_stdout && !cli.json && (admission != 1 || matches_filter) {
            println!(
                "[{number}] kind={kind} adm={admission} arity={arity} msgs={msg_sizes:?} mentions={mentions:?} name={name}"
            );
        }
    }

    if c.at != data.len() {
        return Err(format!("trailing bytes: at={} total={}", c.at, data.len()));
    }

    if emit_stdout && !cli.json {
        println!(
            "\nNon-checked items (admission != 1): {}",
            summary.non_checked.len()
        );
        for item in &summary.non_checked {
            let resolved: Vec<String> = item
                .mentions
                .iter()
                .map(|&m| {
                    let m_name = names
                        .get(m as usize)
                        .map(String::as_str)
                        .unwrap_or("<unknown>");
                    format!("{m}:{m_name}")
                })
                .collect();
            println!(
                "  [{}] kind={} adm={} name={} mentions=[{}]",
                item.number,
                item.kind,
                item.admission,
                item.name,
                resolved.join(", ")
            );
        }
        println!(
            "OK: parsed all {} items, sha256_ok={} msgs, by_kind={:?}, by_adm={:?}",
            summary.count, summary.verified_messages, summary.by_kind, summary.by_adm
        );
    }

    Ok(summary)
}

pub fn inspect_bundle(
    data: &[u8],
    cli: &CliArgs,
    emit_stdout: bool,
    git_rev: Option<&str>,
) -> Result<InspectSummary, String> {
    match inspect_bundle_internal(data, cli, emit_stdout) {
        Ok(summary) => {
            if cli.json {
                print!("{}", receipt_json(cli, &summary, git_rev));
            }
            Ok(summary)
        }
        Err(e) => {
            if cli.json {
                print!("{}", error_receipt_json(cli, &e, data, git_rev));
            }
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u64).to_le_bytes());
        out.extend_from_slice(b);
    }

    fn build_minimal_bundle(magic: &str, admission: u8) -> Vec<u8> {
        let mut out = Vec::new();
        push_bytes(&mut out, magic.as_bytes());
        push_bytes(&mut out, b"test-build");
        push_bytes(&mut out, b"test-maker");
        out.push(0);
        out.extend_from_slice(&1u32.to_le_bytes());

        out.push(2);
        push_bytes(&mut out, b"Prim.Id");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.push(admission);

        let payload = b"payload";
        let digest = sha256(payload);
        out.extend_from_slice(&digest);
        push_bytes(&mut out, payload);

        let mut beside = Vec::new();
        beside.extend_from_slice(&0u32.to_le_bytes());
        beside.extend_from_slice(&0u32.to_le_bytes());
        push_bytes(&mut out, &beside);

        out
    }

    #[test]
    fn rejects_mutated_same_length_magic() {
        let mut bundle = build_minimal_bundle(EXPECTED_MAGIC, 1);
        let target = b"antt stored items 9";
        let pos = bundle
            .windows(EXPECTED_MAGIC.len())
            .position(|w| w == EXPECTED_MAGIC.as_bytes())
            .expect("magic present");
        bundle[pos..pos + target.len()].copy_from_slice(target);

        let cli = CliArgs {
            path: String::new(),
            filter: None,
            json: false,
        };
        let err = inspect_bundle(&bundle, &cli, false, None).unwrap_err();
        assert!(err.contains("unsupported bundle format"), "unexpected err: {err}");
    }

    #[test]
    fn accepts_valid_bundle_and_tracks_non_checked() {
        let bundle = build_minimal_bundle(EXPECTED_MAGIC, 2);
        let cli = CliArgs {
            path: String::new(),
            filter: Some("nonexistent".to_string()),
            json: false,
        };
        let summary = inspect_bundle(&bundle, &cli, false, None).unwrap();
        assert_eq!(summary.count, 1);
        assert_eq!(summary.non_checked.len(), 1);
        assert_eq!(summary.non_checked[0].name, "Prim.Id");
        assert_eq!(summary.bundle_sha256.len(), 64);
    }

    #[test]
    fn test_json_escaping_and_unfiltered_non_checked() {
        assert_eq!(json_escape("hello \"world\" \\ tab\tnewline\n\r\x01"), "\"hello \\\"world\\\" \\\\ tab\\tnewline\\n\\r\\u0001\"");

        let bundle = build_minimal_bundle(EXPECTED_MAGIC, 2);
        let cli = CliArgs {
            path: "test.bundle".to_string(),
            filter: Some("nonexistent-filter-that-would-hide-if-filtered".to_string()),
            json: true,
        };
        let summary = inspect_bundle(&bundle, &cli, false, None).unwrap();
        assert_eq!(summary.non_checked.len(), 1);

        let json = receipt_json(&cli, &summary, None);
        assert!(json.starts_with('{') && json.ends_with("}\n"));
        assert!(json.contains("\"schema_version\": \"antt-inspect-receipt/v1\""));
        assert!(json.contains("\"non_checked_items\": ["));
        assert!(json.contains("\"name\": \"Prim.Id\""));
        assert!(json.contains("\"admission\": 2"));
    }

    #[test]
    fn test_error_receipt() {
        let bundle = b"invalid magic";
        let cli = CliArgs {
            path: "test.bundle".to_string(),
            filter: None,
            json: true,
        };
        let err = inspect_bundle(bundle, &cli, false, None).unwrap_err();
        assert!(err.contains("EOF take") || err.contains("EOF u8") || err.contains("unsupported bundle format"));

        let json = error_receipt_json(&cli, &err, bundle, None);
        assert!(json.starts_with('{') && json.ends_with("}\n"));
        assert!(json.contains("\"structure_valid\": false"));
        assert!(json.contains(&format!("\"error\": {}", json_escape(&err))));
    }

    #[test]
    fn test_take_overflow_non_zero_offset() {
        // Cursor.at near usize::MAX so self.at.checked_add(n) overflows instead
        // of wrapping silently (debug-mode safety: must return an error, not panic).
        let buf: Vec<u8> = vec![0; 8];
        let mut c = Cursor { buf: &buf, at: usize::MAX };
        let err = c.take(1).unwrap_err();
        assert_eq!(err, "EOF take");
    }

    #[test]
    fn test_take_bounds_error_non_zero_offset() {
        let buf: Vec<u8> = vec![0u8; 4];
        let mut c = Cursor { buf: &buf, at: 2 };
        // take(3) => end=5 > buf.len()=4: bounds error, not a panic.
        let err = c.take(3).unwrap_err();
        assert_eq!(err, "EOF take");
        assert_eq!(c.at, 2);
    }

    #[test]
    fn test_take_success_non_zero_offset() {
        let buf: Vec<u8> = vec![1, 2, 3, 4];
        let mut c = Cursor { buf: &buf, at: 1 };
        let s = c.take(2).unwrap();
        assert_eq!(s, &[2, 3]);
        assert_eq!(c.at, 3);
    }

    #[test]
    fn test_git_rev_some_appears_in_both_receipts() {
        let rev = "deadbeef";
        let cli = CliArgs {
            path: "test.bundle".to_string(),
            filter: None,
            json: true,
        };

        // receipt_json includes git_rev
        let summary = InspectSummary {
            magic: EXPECTED_MAGIC.to_string(),
            build: "b".to_string(),
            made_by_last: "m".to_string(),
            clean: 0,
            count: 0,
            header_at: 0,
            total_bytes: 0,
            bundle_sha256: "0".repeat(64),
            verified_messages: 0,
            by_kind: Default::default(),
            by_adm: Default::default(),
            non_checked: Vec::new(),
        };
        let ok_json = receipt_json(&cli, &summary, Some(rev));
        // Comma between version and git_rev when git_rev is Some.
        assert!(ok_json.contains(&format!(
            "\"version\": \"{}\",\n    \"git_rev\": \"{rev}\"",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(ok_json.contains(&format!("\"git_rev\": \"{rev}\"")));

        // error_receipt_json includes git_rev with comma after version.
        let err_json = error_receipt_json(&cli, "boom", b"data", Some(rev));
        assert!(err_json.contains(&format!(
            "\"version\": \"{}\",\n    \"git_rev\": \"{rev}\"",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(err_json.contains(&format!("\"git_rev\": \"{rev}\"")));
        assert!(err_json.contains("\"structure_valid\": false"));
    }

    #[test]
    fn test_git_rev_none_omits_cleanly() {
        let cli = CliArgs {
            path: "test.bundle".to_string(),
            filter: None,
            json: true,
        };

        let summary = InspectSummary {
            magic: EXPECTED_MAGIC.to_string(),
            build: "b".to_string(),
            made_by_last: "m".to_string(),
            clean: 0,
            count: 0,
            header_at: 0,
            total_bytes: 0,
            bundle_sha256: "0".repeat(64),
            verified_messages: 0,
            by_kind: Default::default(),
            by_adm: Default::default(),
            non_checked: Vec::new(),
        };
        let ok_json = receipt_json(&cli, &summary, None);
        assert!(!ok_json.contains("git_rev"), "git_rev must be omitted when None: {ok_json}");

        let err_json = error_receipt_json(&cli, "boom", b"data", None);
        assert!(!err_json.contains("git_rev"), "git_rev must be omitted when None: {err_json}");

        // inspector block must remain valid JSON (no dangling comma or missing key).
        let inspector = ok_json
            .split_once("\"inspector\": {")
            .map(|(_, rest)| rest.split_once("}").unwrap().0)
            .expect("inspector block present");
        assert!(!inspector.ends_with(','), "trailing comma in inspector: {inspector}");
        assert!(inspector.contains("\"name\"") && inspector.contains("\"version\""));
    }

    #[test]
    fn test_receipt_structure_is_balanced() {
        let cli = CliArgs {
            path: "test.bundle".to_string(),
            filter: None,
            json: true,
        };
        let summary = InspectSummary {
            magic: EXPECTED_MAGIC.to_string(),
            build: "b".to_string(),
            made_by_last: "m".to_string(),
            clean: 0,
            count: 1,
            header_at: 0,
            total_bytes: 1,
            bundle_sha256: "0".repeat(64),
            verified_messages: 0,
            by_kind: Default::default(),
            by_adm: Default::default(),
            non_checked: Vec::new(),
        };
        let ok_json = receipt_json(&cli, &summary, None);
        let err_json = error_receipt_json(&cli, "boom", b"x", None);

        for json in [&ok_json, &err_json] {
            assert!(json.starts_with("{") && json.ends_with("}\n"));
            assert_eq!(json.matches('{').count(), json.matches('}').count());
            assert_eq!(json.matches('[').count(), json.matches(']').count());
            assert!(json.contains("\"schema_version\": \"antt-inspect-receipt/v1\""));
            assert!(json.contains("\"inspector\":"));
            assert!(json.contains("\"bundle\":"));
            assert!(json.contains("\"not_checker_replay\": true"));
            // No raw unescaped control characters outside of JSON escapes.
            assert!(!json.chars().any(|c| (c as u32) < 0x20 && c != '\n'), "control char in: {json:?}");
        }

        assert!(ok_json.contains("\"structure_valid\": true"));
        assert!(err_json.contains("\"structure_valid\": false"));
    }
}
