use std::{fs, path::Path};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use veilshare_core::{lineage::ShareRecord, schema::FeedManifest};

use crate::github::{Attempt, ExpectedFiles, Files};

/// About 1.8e-15 collision probability at this cap for uniformly random 96-bit nonces.
pub const STOP_NONCES: u32 = 1 << 24;
pub const WARN_NONCES: u32 = STOP_NONCES / 2;

#[derive(Serialize, Deserialize)]
pub struct State {
    pub feed: FeedManifest,
    pub records: Vec<ShareRecord>,
    pub envelope_digest: String,
    pub feed_digest: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Pending {
    pub id: String,
    pub files: Files,
    pub next: State,
    pub attempt: Option<Attempt>,
    pub receipt: Option<ShareReceipt>,
    #[serde(default)]
    pub expected_files: ExpectedFiles,
}

#[derive(Serialize, Deserialize)]
pub struct ShareReceipt {
    pub operation: String,
    pub fingerprint: String,
    pub share_id: String,
    pub revision: u32,
    pub action: String,
    pub count: usize,
}

pub struct Db(Connection);

impl Db {
    pub fn open(path: &Path, allow_create: bool) -> Result<Self> {
        let exists = match fs::symlink_metadata(path) {
            Ok(m) => {
                ensure!(m.is_file(), "vault database is not a regular file");
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    m.mode() & 0o077 == 0 && m.uid() == unsafe { libc::geteuid() },
                    "vault database must be owner-only"
                );
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        ensure!(
            exists || allow_create,
            "vault state missing; refusing to reset nonce budget"
        );
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        if !exists {
            let parent = path.parent().context("invalid database path")?;
            let temporary = tempfile::NamedTempFile::new_in(parent)?;
            Connection::open_with_flags(temporary.path(), flags)?.execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE control (slot INTEGER PRIMARY KEY CHECK(slot=1),
                   consumed INTEGER NOT NULL CHECK(consumed>=0), state TEXT, pending TEXT);
                 CREATE TABLE receipts (operation TEXT PRIMARY KEY, receipt TEXT NOT NULL);
                 INSERT INTO control VALUES (1, 0, NULL, NULL);
                 PRAGMA user_version=1;
                 COMMIT;",
            )?;
            temporary.as_file().sync_all()?;
            temporary.persist_noclobber(path)?;
            fs::File::open(parent)?.sync_all()?;
        }
        let conn = Connection::open_with_flags(path, flags)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        let version: u32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        ensure!(version == 1, "unknown or incomplete vault database version");
        Ok(Self(conn))
    }

    pub fn seed(&self, state: &State) -> Result<()> {
        let n = self.0.execute("UPDATE control SET state=? WHERE slot=1 AND state IS NULL AND consumed=0 AND pending IS NULL",
            [serde_json::to_string(state)?])?;
        ensure!(
            n == 1,
            "vault database already initialized or nonce state inconsistent"
        );
        Ok(())
    }

    pub fn state(&self) -> Result<Option<State>> {
        self.load("SELECT state FROM control WHERE slot=1")
    }

    pub fn pending(&self) -> Result<Option<Pending>> {
        self.load("SELECT pending FROM control WHERE slot=1")
    }

    fn load<T: serde::de::DeserializeOwned>(&self, sql: &str) -> Result<Option<T>> {
        let raw: Option<String> = self.0.query_row(sql, [], |row| row.get(0))?;
        raw.as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| anyhow::anyhow!("vault state is inconsistent"))
    }

    pub fn nonce_count(&self) -> Result<u32> {
        Ok(self
            .0
            .query_row("SELECT consumed FROM control WHERE slot=1", [], |row| {
                row.get(0)
            })?)
    }

    pub fn reserve(&self) -> Result<()> {
        let result = self.0.execute(
            "UPDATE control SET consumed=consumed+1 WHERE slot=1 AND state IS NOT NULL AND pending IS NULL AND consumed < ?",
            [STOP_NONCES],
        )?;
        ensure!(
            result == 1,
            "nonce budget exhausted or publication recovery required"
        );
        Ok(())
    }

    pub fn stage(&self, pending: &Pending) -> Result<()> {
        ensure!(
            self.0.execute(
                "UPDATE control SET pending=? WHERE slot=1 AND pending IS NULL",
                [serde_json::to_string(pending)?]
            )? == 1,
            "publication pending"
        );
        Ok(())
    }

    pub fn set_attempt(&self, pending: &Pending) -> Result<()> {
        ensure!(
            self.0.execute(
                "UPDATE control SET pending=? WHERE slot=1 AND json_extract(pending, '$.id')=?",
                [&serde_json::to_string(pending)?, &pending.id]
            )? == 1,
            "outbox lost its pending operation"
        );
        Ok(())
    }

    pub fn receipt(&self, operation: &str) -> Result<Option<ShareReceipt>> {
        use rusqlite::OptionalExtension;
        let raw: Option<String> = self
            .0
            .query_row(
                "SELECT receipt FROM receipts WHERE operation=?",
                [operation],
                |row| row.get(0),
            )
            .optional()?;
        raw.as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| anyhow::anyhow!("publication receipt is inconsistent"))
    }

    pub fn save_receipt(&self, receipt: &ShareReceipt) -> Result<()> {
        save_receipt(&self.0, receipt)
    }

    pub fn finalize(&mut self, pending: &Pending) -> Result<()> {
        let txn = self.0.transaction()?;
        if let Some(receipt) = &pending.receipt {
            save_receipt(&txn, receipt)?;
        }
        ensure!(txn.execute(
            "UPDATE control SET state=?, pending=NULL WHERE slot=1 AND json_extract(pending, '$.id')=?",
            [&serde_json::to_string(&pending.next)?, &pending.id])? == 1, "outbox lost its pending operation");
        txn.commit()?;
        Ok(())
    }
}

fn save_receipt(conn: &Connection, receipt: &ShareReceipt) -> Result<()> {
    conn.execute(
        "INSERT INTO receipts VALUES (?, ?)",
        [&receipt.operation, &serde_json::to_string(receipt)?],
    )?;
    Ok(())
}
