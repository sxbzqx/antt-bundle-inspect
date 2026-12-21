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
        let s = self.buf.get(self.at..self.at + n).ok_or("EOF take")?;
        self.at += n;
        Ok(s)
    }
    pub fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.u64()? as usize;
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

#[allow(dead_code)]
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

pub fn inspect_bundle(data: &[u8], cli: &CliArgs, emit_stdout: bool) -> Result<InspectSummary, String> {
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

    if emit_stdout {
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

        if cli.part {
            // В режиме part после signature/mentions в reader.rs идут binders + bytes();
            // если упадёт на EOF, значит в этом бандле есть хвост part.
        }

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

        if emit_stdout && (admission != 1 || matches_filter) {
            println!(
                "[{number}] kind={kind} adm={admission} arity={arity} msgs={msg_sizes:?} mentions={mentions:?} name={name}"
            );
        }
    }

    if c.at != data.len() {
        return Err(format!("trailing bytes: at={} total={}", c.at, data.len()));
    }

    summary.header_at = c.at;

    if emit_stdout {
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
        out.push(0); // clean
        out.extend_from_slice(&1u32.to_le_bytes()); // count = 1

        // item 0: kind=2 (1 msg), name="Prim.Id", place=0
        out.push(2);
        push_bytes(&mut out, b"Prim.Id");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.push(admission);

        let payload = b"payload";
        let digest = sha256(payload);
        out.extend_from_slice(&digest);
        push_bytes(&mut out, payload);

        // beside: arity=0, mention_count=0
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
            part: false,
            filter: None,
        };
        let err = inspect_bundle(&bundle, &cli, false).unwrap_err();
        assert!(err.contains("unsupported bundle format"), "unexpected err: {err}");
    }

    #[test]
    fn accepts_valid_bundle_and_tracks_non_checked() {
        let bundle = build_minimal_bundle(EXPECTED_MAGIC, 2);
        let cli = CliArgs {
            path: String::new(),
            part: false,
            filter: Some("nonexistent".to_string()),
        };
        let summary = inspect_bundle(&bundle, &cli, false).unwrap();
        assert_eq!(summary.count, 1);
        assert_eq!(summary.non_checked.len(), 1);
        assert_eq!(summary.non_checked[0].name, "Prim.Id");
        assert_eq!(summary.bundle_sha256.len(), 64);
    }
}
