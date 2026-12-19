//! Prototype restore and clone defences for SHRINCS state, written against bdk-dev's `StateStore`
//! trait so that they can be offered upstream later. Two independent layers:
//!
//! * [`SelfIdFileStore`]: a file store whose state file records its own inode number and birth
//!   time. A file that was copied, restored from an archive or put back from a backup is a new
//!   file, so the record no longer matches and the key is permanently moved to the stateless path.
//!   It needs no second device. It does NOT see a rollback below the filesystem (VM snapshot,
//!   block-level image, LVM/ZFS/btrfs rollback), where inode and birth time come back too.
//! * [`Redundant`]: the "Redundancy" rule of the SHRINCS state guide (bitcoin/bips#2407,
//!   docs/state.md): keep the counter at two sites and never sign below the higher one. A counter
//!   is used only when both sites handed out exactly that counter to this signer.
//!
//! Both catch mistakes (backups, failover, cloning), not an attacker who can write to every site.
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use bdk_wallet::shrincs::{KeyState, PublicKey, StateStore, Structure};

/// Any failure of a guard store. The caller must not sign with any counter after an error.
#[derive(Debug)]
pub struct GuardError(pub String);

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<E: fmt::Display>(what: &str) -> impl FnOnce(E) -> GuardError + '_ {
    move |e| GuardError(format!("{what}: {e}"))
}

/// What a state file says once its own identity record is checked.
enum Seen {
    Missing,
    Trusted(KeyState),
    /// The file is not the one the signer wrote: copied, restored or hard-linked.
    Foreign(String),
}

/// A file store which detects that its state file was copied or restored.
pub struct SelfIdFileStore {
    dir: PathBuf,
}

/// The identity of an open file: inode number and birth time in nanoseconds.
fn identity(file: &File) -> Result<(u64, u128, u64), GuardError> {
    let meta = file.metadata().map_err(err("stat"))?;
    let born = meta
        .created()
        .map_err(err("this filesystem does not record file birth times"))?
        .duration_since(UNIX_EPOCH)
        .map_err(err("birth time"))?
        .as_nanos();
    Ok((meta.ino(), born, meta.nlink()))
}

impl SelfIdFileStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, GuardError> {
        fs::create_dir_all(dir.as_ref()).map_err(err("create state directory"))?;
        Ok(Self { dir: dir.as_ref().to_path_buf() })
    }

    fn path(&self, key: &PublicKey, extension: &str) -> PathBuf {
        self.dir.join(format!("{key}.{extension}"))
    }

    /// An exclusive kernel lock. The kernel releases it when the process dies, so a crash never
    /// leaves the key locked.
    fn lock(&self, key: &PublicKey) -> Result<File, GuardError> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.path(key, "lock"))
            .map_err(err("open lock"))?;
        file.lock().map_err(err("lock"))?;
        Ok(file)
    }

    fn read(&self, key: &PublicKey) -> Result<Seen, GuardError> {
        let path = self.path(key, "state");
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Seen::Missing),
            Err(e) => return Err(err("open state")(e)),
        };
        let mut content = String::new();
        file.read_to_string(&mut content).map_err(err("read state"))?;
        let mut lines = content.lines();
        let corrupt = || GuardError(format!("state file {} is corrupt", path.display()));
        let state = match lines.next().ok_or_else(corrupt)? {
            // A record of exhaustion is always safe to believe, wherever the file came from.
            "exhausted" => return Ok(Seen::Trusted(KeyState::Exhausted)),
            other => other
                .strip_prefix("next=")
                .and_then(|n| n.parse::<u64>().ok())
                .map(KeyState::Next)
                .ok_or_else(corrupt)?,
        };
        let field = |line: Option<&str>, name: &str| -> Option<u128> {
            line?.strip_prefix(name)?.parse::<u128>().ok()
        };
        let inode = field(lines.next(), "inode=").ok_or_else(corrupt)?;
        let born = field(lines.next(), "born=").ok_or_else(corrupt)?;
        let (real_inode, real_born, links) = identity(&file)?;
        if links != 1 {
            return Ok(Seen::Foreign(format!("{links} hard links")));
        }
        if u128::from(real_inode) != inode || real_born != born {
            return Ok(Seen::Foreign(format!(
                "written as inode {inode} born {born}, found as inode {real_inode} born {real_born}"
            )));
        }
        Ok(Seen::Trusted(state))
    }

    fn write(&self, key: &PublicKey, state: KeyState) -> Result<(), GuardError> {
        let tmp = self.path(key, "tmp");
        // A fresh file every time: its inode and birth time are fixed now and survive the rename.
        let _ = fs::remove_file(&tmp);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(err("create temporary state"))?;
        let content = match state {
            KeyState::Next(n) => {
                let (inode, born, _) = identity(&file)?;
                format!("next={n}\ninode={inode}\nborn={born}\n")
            }
            KeyState::Exhausted => String::from("exhausted\n"),
        };
        file.write_all(content.as_bytes()).map_err(err("write state"))?;
        file.sync_all().map_err(err("sync state"))?;
        drop(file);
        fs::rename(&tmp, self.path(key, "state")).map_err(err("rename state"))?;
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(err("sync state directory"))
    }
}

impl StateStore for SelfIdFileStore {
    type Error = GuardError;

    fn register(&mut self, key: &PublicKey) -> Result<(), GuardError> {
        let _lock = self.lock(key)?;
        match self.read(key)? {
            Seen::Missing => self.write(key, KeyState::Next(0)),
            _ => Err(GuardError(String::from("key is already registered"))),
        }
    }

    fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, GuardError> {
        Ok(match self.read(key)? {
            Seen::Missing => None,
            Seen::Trusted(state) => Some(state),
            Seen::Foreign(_) => Some(KeyState::Exhausted),
        })
    }

    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> Result<Option<u64>, GuardError> {
        let _lock = self.lock(key)?;
        let state = match self.read(key)? {
            Seen::Missing => return Ok(None),
            Seen::Trusted(state) => state,
            Seen::Foreign(why) => {
                eprintln!("guard: state file is a copy or a restore ({why}); key moved to the stateless path");
                self.write(key, KeyState::Exhausted)?;
                return Ok(None);
            }
        };
        match state.usable_counter(structure) {
            Some(counter) => {
                let next = match counter.checked_add(1) {
                    Some(next) if KeyState::Next(next).usable_counter(structure).is_some() => {
                        KeyState::Next(next)
                    }
                    _ => KeyState::Exhausted,
                };
                self.write(key, next)?;
                Ok(Some(counter))
            }
            None => {
                if state != KeyState::Exhausted {
                    self.write(key, KeyState::Exhausted)?;
                }
                Ok(None)
            }
        }
    }

    fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), GuardError> {
        self.write(key, KeyState::Exhausted)
    }
}

/// Two state sites combined by the state guide's redundancy rule.
pub struct Redundant<A, B> {
    pub a: A,
    pub b: B,
}

/// How far one site may be behind the other before the key is given up to the stateless path.
const MAX_CATCH_UP: u32 = 4096;

impl<A: StateStore, B: StateStore> Redundant<A, B> {
    fn give_up(&mut self, key: &PublicKey, why: &str) -> Result<Option<u64>, GuardError> {
        eprintln!("guard: {why}; key moved to the stateless path");
        self.a.mark_exhausted(key).map_err(err("site A"))?;
        self.b.mark_exhausted(key).map_err(err("site B"))?;
        Ok(None)
    }
}

impl<A: StateStore, B: StateStore> StateStore for Redundant<A, B> {
    type Error = GuardError;

    fn register(&mut self, key: &PublicKey) -> Result<(), GuardError> {
        self.a.register(key).map_err(err("site A"))?;
        self.b.register(key).map_err(err("site B"))
    }

    fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, GuardError> {
        let a = self.a.state(key).map_err(err("site A"))?;
        let b = self.b.state(key).map_err(err("site B"))?;
        Ok(match (a, b) {
            (None, None) => None,
            (Some(KeyState::Next(x)), Some(KeyState::Next(y))) => Some(KeyState::Next(x.max(y))),
            // One site exhausted, or one site missing: the stateful path is over.
            _ => Some(KeyState::Exhausted),
        })
    }

    /// Returns a counter only when both sites handed out exactly that counter to this caller.
    /// Each site never hands out a counter twice, so neither does the pair, whichever site was
    /// rolled back or copied.
    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> Result<Option<u64>, GuardError> {
        let known_a = self.a.state(key).map_err(err("site A"))?.is_some();
        let known_b = self.b.state(key).map_err(err("site B"))?.is_some();
        if !known_a && !known_b {
            return Ok(None);
        }
        if known_a != known_b {
            return self.give_up(key, "one state site has no record of this key");
        }
        let mut a = self.a.reserve(key, structure).map_err(err("site A"))?;
        let mut b = self.b.reserve(key, structure).map_err(err("site B"))?;
        let mut burned = 0u32;
        loop {
            match (a, b) {
                (Some(x), Some(y)) if x == y => {
                    if burned > 0 {
                        eprintln!("guard: state sites disagreed; skipped {burned} counters to the higher one");
                    }
                    return Ok(Some(x));
                }
                (Some(x), Some(y)) => {
                    burned += 1;
                    if burned > MAX_CATCH_UP {
                        return self.give_up(key, "state sites are too far apart");
                    }
                    if x < y {
                        a = self.a.reserve(key, structure).map_err(err("site A"))?;
                    } else {
                        b = self.b.reserve(key, structure).map_err(err("site B"))?;
                    }
                }
                _ => return self.give_up(key, "one state site is exhausted"),
            }
        }
    }

    fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), GuardError> {
        let a = self.a.mark_exhausted(key).map_err(err("site A"));
        let b = self.b.mark_exhausted(key).map_err(err("site B"));
        a.and(b)
    }
}
