use std::collections::BTreeMap;
use std::env;
use std::fs;

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.at).ok_or("EOF u8")?;
        self.at += 1;
        Ok(b)
    }
    fn u32(&mut self) -> Result<u32, String> {
        let s = self.buf.get(self.at..self.at + 4).ok_or("EOF u32")?;
        self.at += 4;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        let s = self.buf.get(self.at..self.at + 8).ok_or("EOF u64")?;
        self.at += 8;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let s = self.buf.get(self.at..self.at + n).ok_or("EOF take")?;
        self.at += n;
        Ok(s)
    }
    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.u64()? as usize;
        self.take(n)
    }
    fn str(&mut self) -> Result<String, String> {
        let b = self.bytes()?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }
}

fn parse_beside(bytes: &[u8], number: u32, name: &str) -> Result<(u32, Vec<u32>), String> {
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

struct CliArgs {
    path: String,
    part: bool,
    filter: Option<String>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = env::args().skip(1);
    let mut part = false;
    let mut filter = None;
    let mut path = None;

    while let Some(arg) = args.next() {
        if arg == "--part" {
            part = true;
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
        part,
        filter,
    })
}

struct NonCheckedItem {
    number: u32,
    kind: u8,
    admission: u8,
    name: String,
    mentions: Vec<u32>,
}

fn main() -> Result<(), String> {
    let cli = parse_args()?;
    let data = fs::read(&cli.path).map_err(|e| format!("{}: {e}", cli.path))?;
    let mut c = Cursor { buf: &data, at: 0 };

    let magic = c.str()?;
    let build = c.str()?;
    let made_by = c.str()?;
    let clean = c.u8()?;
    let count = c.u32()?;

    println!(
        "magic={magic:?} clean={clean} count={count} header_at={}/{}",
        c.at,
        data.len()
    );
    println!("build={build}");
    println!("made_by_last={:?}", made_by.lines().last().unwrap_or(""));

    let mut by_kind: BTreeMap<u8, usize> = BTreeMap::new();
    let mut by_adm: BTreeMap<u8, usize> = BTreeMap::new();
    let mut names: Vec<String> = Vec::with_capacity(count as usize);
    let mut non_checked: Vec<NonCheckedItem> = Vec::new();
    let mut verified_messages: usize = 0;

    for number in 0..count {
        let kind = c.u8()?;
        let name = c.str()?;
        let place = c.u32()?;
        let admission = c.u8()?;
        if place != number {
            return Err(format!("item {number} ({name}): place={place}"));
        }
        *by_kind.entry(kind).or_default() += 1;
        *by_adm.entry(admission).or_default() += 1;
        names.push(name.clone());

        if admission == 4 {
            let _digest = c.take(32)?;
            let empty = c.bytes()?;
            if !empty.is_empty() {
                return Err(format!("item {number} ({name}): non-empty admission=4 payload"));
            }
            if admission != 1 {
                non_checked.push(NonCheckedItem {
                    number,
                    kind,
                    admission,
                    name,
                    mentions: Vec::new(),
                });
            }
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
            verified_messages += 1;
            msg_sizes.push(payload.len());
        }

        let beside_bytes = c.bytes()?;
        let (arity, mentions) = parse_beside(beside_bytes, number, &name)?;

        if cli.part {
            // В режиме part после signature/mentions в reader.rs идут binders + bytes();
            // если упадёт на EOF, значит в этом бандле есть хвост part.
        }

        if admission != 1 {
            non_checked.push(NonCheckedItem {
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

        if admission != 1 || matches_filter {
            println!(
                "[{number}] kind={kind} adm={admission} arity={arity} msgs={msg_sizes:?} mentions={mentions:?} name={name}"
            );
        }
    }

    if c.at != data.len() {
        return Err(format!("trailing bytes: at={} total={}", c.at, data.len()));
    }

    println!("\nNon-checked items (admission != 1): {}", non_checked.len());
    for item in &non_checked {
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
        "OK: parsed all {count} items, sha256_ok={verified_messages} msgs, by_kind={by_kind:?}, by_adm={by_adm:?}"
    );
    Ok(())
}
