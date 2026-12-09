//! Append-only block log (v0.9.7). Replaces rewriting the whole chain.bin on every new tip.
//!
//! File `DIR/blocks.log`: repeated records `[u32 LE length][u32 LE crc32(payload)][payload]`,
//! payload = bincode(Block). Record i is the block at height i + 1 (genesis is not stored).
//! - append / append_batch: write the record(s), then fsync. A crash leaves at most one torn
//!   record at the end.
//! - open: read records until the first short or bad-checksum one, then cut the file there.
//! - truncate(n): keep the first n records (after a reorg; only unfinalized blocks), fsync.
//! The log is still never trusted: run_node re-validates every block it loads.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Refuse absurd lengths (a corrupt header must not make us allocate gigabytes).
/// Blocks already have to fit in one 4 MiB network frame.
pub const MAX_RECORD: u32 = 64 << 20;

pub struct BlockLog {
    file: File,
    /// Byte offset where record i starts; offsets.len() == record count.
    offsets: Vec<u64>,
    end: u64,
}

impl BlockLog {
    /// Opens (or creates) the log and returns every intact record, oldest first.
    pub fn open(path: &Path) -> io::Result<(BlockLog, Vec<Vec<u8>>)> {
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let (mut offsets, mut records, mut pos) = (Vec::new(), Vec::new(), 0usize);
        while pos + 8 <= bytes.len() {
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            let crc = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap());
            let start = pos + 8;
            if len > MAX_RECORD || start + len as usize > bytes.len() {
                break; // torn write at the end
            }
            let payload = &bytes[start..start + len as usize];
            if crc32(payload) != crc {
                break; // damaged: keep everything before it
            }
            offsets.push(pos as u64);
            records.push(payload.to_vec());
            pos = start + len as usize;
        }
        if pos != bytes.len() {
            eprintln!("[blocklog] dropping {} damaged byte(s) at the end of {}", bytes.len() - pos, path.display());
            file.set_len(pos as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start(pos as u64))?;
        Ok((BlockLog { file, offsets, end: pos as u64 }, records))
    }

    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    /// Appends one record and makes it durable before returning.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn append(&mut self, payload: &[u8]) -> io::Result<()> {
        self.append_batch(std::slice::from_ref(&payload))
    }

    /// Appends several records with ONE fsync (startup migration, catching up after sync).
    pub fn append_batch<P: AsRef<[u8]>>(&mut self, payloads: &[P]) -> io::Result<()> {
        let mut buf = Vec::new();
        let mut new_offsets = Vec::with_capacity(payloads.len());
        for p in payloads {
            let p = p.as_ref();
            if p.len() as u64 > MAX_RECORD as u64 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "record too large"));
            }
            new_offsets.push(self.end + buf.len() as u64);
            buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
            buf.extend_from_slice(&crc32(p).to_le_bytes());
            buf.extend_from_slice(p);
        }
        if buf.is_empty() {
            return Ok(());
        }
        self.file.seek(SeekFrom::Start(self.end))?;
        if let Err(e) = self.file.write_all(&buf).and_then(|_| self.file.sync_data()) {
            // don't leave a half-written batch behind our in-memory view
            let _ = self.file.set_len(self.end);
            return Err(e);
        }
        self.offsets.extend(new_offsets);
        self.end += buf.len() as u64;
        Ok(())
    }

    /// Keeps the first `n` records.
    pub fn truncate(&mut self, n: usize) -> io::Result<()> {
        if n >= self.offsets.len() {
            return Ok(());
        }
        self.end = self.offsets[n];
        self.offsets.truncate(n);
        self.file.set_len(self.end)?;
        self.file.sync_all()
    }
}

/// CRC-32 (IEEE). Detects torn or garbled writes; not a defense against someone who can edit
/// the node's disk (they own the node anyway, and every block is re-validated on load).
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("latens-blocklog-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn crc32_known_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn append_reopen_truncate_and_torn_tail() {
        let p = tmp("main");
        {
            let (mut log, recs) = BlockLog::open(&p).unwrap();
            assert!(recs.is_empty());
            for i in 0..3u8 {
                log.append(&vec![i; 100 + i as usize]).unwrap();
            }
            log.append_batch(&[vec![3u8; 103], vec![4u8; 104]]).unwrap();
            assert_eq!(log.len(), 5);
            log.truncate(3).unwrap(); // reorg drops 2 blocks
            log.append(b"new-3").unwrap();
        }
        {
            // crash mid-append: half a record at the end
            let mut f = OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(&[200, 0, 0, 0, 1, 2]).unwrap();
        }
        let (mut log, recs) = BlockLog::open(&p).unwrap();
        assert_eq!(recs.len(), 4);
        assert_eq!(recs[2], vec![2u8; 102]);
        assert_eq!(recs[3], b"new-3".to_vec());
        log.append(b"after-crash").unwrap();
        drop(log);
        let (_, recs) = BlockLog::open(&p).unwrap();
        assert_eq!(recs.len(), 5);
        // garble a byte inside record 1: records from there on are dropped
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[8 + 100 + 8 + 10] ^= 0xFF;
        std::fs::write(&p, &bytes).unwrap();
        let (_, recs) = BlockLog::open(&p).unwrap();
        assert_eq!(recs.len(), 1);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn absurd_length_header_is_treated_as_damage() {
        let p = tmp("huge");
        std::fs::write(&p, [0xFF, 0xFF, 0xFF, 0x7F, 0, 0, 0, 0, 1, 2, 3]).unwrap();
        let (log, recs) = BlockLog::open(&p).unwrap();
        assert!(recs.is_empty());
        assert_eq!(log.len(), 0);
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
        let _ = std::fs::remove_file(&p);
    }
}
