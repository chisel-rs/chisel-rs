//! The admin audit file (decision 0015 §9): one JSON object per line, appended only, read back
//! by `audit.get` from a cursor (an entry's `seq`).

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::sync::Mutex;

use chisel_core::admin::Refusal;
use serde_json::{Value, json};

/// How many entries `audit.get` returns when it names no limit, and at most.
const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1000;
/// The bytes of entries one answer holds, under the frame's cap.
const MAX_BYTES: usize = 768 * 1024;

pub(crate) struct Log {
    path: String,
    /// The file and the last `seq` written.
    file: Mutex<(File, u64)>,
}

impl Log {
    pub(crate) fn open(path: &str) -> Result<Log, String> {
        let failed = |e: std::io::Error| format!("Failed to open the admin audit file {path}: {e}");
        let file = chisel_core::fsperm::private_options()
            .create(true)
            .append(true)
            .open(path)
            .map_err(failed)?;
        let last = entries(path)
            .map_err(failed)?
            .filter_map(|(_, entry)| entry["seq"].as_u64())
            .max()
            .unwrap_or(0);
        Ok(Log {
            path: path.to_owned(),
            file: Mutex::new((file, last)),
        })
    }

    /// Append the entry of `op` by `who` (an object naming who did it: a session's identity,
    /// or the node itself), with its result, a refusal's reason and the op's `detail`.
    pub(super) fn record(
        &self,
        mut who: Value,
        op: &str,
        refusal: Option<&Refusal>,
        detail: Option<Value>,
    ) -> std::io::Result<()> {
        who["op"] = op.into();
        who["result"] = refusal.map_or("ok", |r| r.code.as_str()).into();
        if let Some(r) = refusal {
            who["reason"] = r.text.as_str().into();
        }
        if let Some(detail) = detail {
            who["bundle"] = detail;
        }
        self.append(who)
    }

    /// Append `entry`, giving it the next `seq` and the time.
    pub(crate) fn append(&self, mut entry: Value) -> std::io::Result<()> {
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        file.1 += 1;
        entry["seq"] = file.1.into();
        entry["time"] = jiff::Timestamp::now().to_string().into();
        let mut line = entry.to_string();
        line.push('\n');
        file.0.write_all(line.as_bytes())
    }

    /// The entries after `after`: `{"entries", "next", "more"}`, where `next` is the cursor
    /// for the following page.
    pub(super) fn read(&self, after: u64, limit: Option<u32>) -> std::io::Result<Value> {
        let limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize;
        let (mut page, mut bytes, mut next, mut more) = (Vec::new(), 0, after, false);
        for (length, entry) in entries(&self.path)? {
            let Some(seq) = entry["seq"].as_u64().filter(|seq| *seq > after) else {
                continue;
            };
            bytes += length;
            if page.len() == limit || bytes > MAX_BYTES {
                more = true;
                break;
            }
            next = seq;
            page.push(entry);
        }
        Ok(json!({"entries": page, "next": next, "more": more}))
    }
}

/// Each readable line of the file with its length; a broken line is passed over.
fn entries(path: &str) -> std::io::Result<impl Iterator<Item = (usize, Value)>> {
    let lines = BufReader::new(File::open(path)?).split(b'\n');
    Ok(lines
        .map_while(Result::ok)
        .filter_map(|line| Some((line.len(), serde_json::from_slice(&line).ok()?))))
}
