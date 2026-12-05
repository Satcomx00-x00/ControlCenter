//! File operations. They run inside a worker that already has the identity of
//! the session's OS user (helper process or impersonating thread), so the OS
//! enforces that user's permissions; nothing here checks access itself.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    time::UNIX_EPOCH,
};

use cc_proto::{DirEntry, EntryKind, FILE_CHUNK_MAX, FileOp, FileReply, b64};

/// Largest directory listing sent back.
const MAX_ENTRIES: usize = 20_000;

/// What the worker knows about its user.
#[derive(Debug, Clone)]
pub struct Context {
    pub home: String,
    pub roots: Vec<String>,
}

fn absolute(path: &str) -> io::Result<&Path> {
    let p = Path::new(path);
    if p.is_absolute() {
        Ok(p)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must be absolute",
        ))
    }
}

fn entry(name: String, meta: &fs::Metadata) -> DirEntry {
    let ft = meta.file_type();
    let kind = if ft.is_symlink() {
        EntryKind::Link
    } else if ft.is_dir() {
        EntryKind::Dir
    } else if ft.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    };
    DirEntry {
        name,
        kind,
        size: if ft.is_file() { meta.len() } else { 0 },
        modified: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64),
        readonly: meta.permissions().readonly(),
    }
}

fn list(path: &str) -> io::Result<FileReply> {
    let dir = absolute(path)?;
    let mut entries = Vec::new();
    for item in fs::read_dir(dir)? {
        let Ok(item) = item else { continue };
        let name = item.file_name().to_string_lossy().into_owned();
        // A broken entry (e.g. no permission to stat) is still shown.
        let e = match item.metadata() {
            Ok(meta) => entry(name, &meta),
            Err(_) => DirEntry {
                name,
                kind: EntryKind::Other,
                size: 0,
                modified: None,
                readonly: true,
            },
        };
        entries.push(e);
        if entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    entries.sort_by(|a, b| {
        (a.kind != EntryKind::Dir, a.name.to_lowercase())
            .cmp(&(b.kind != EntryKind::Dir, b.name.to_lowercase()))
    });
    Ok(FileReply::List {
        path: path.to_string(),
        entries,
    })
}

fn stat(path: &str) -> io::Result<FileReply> {
    let p = absolute(path)?;
    let meta = fs::symlink_metadata(p)?;
    let name = p
        .file_name()
        .map_or_else(|| path.to_string(), |n| n.to_string_lossy().into_owned());
    Ok(FileReply::Stat {
        entry: entry(name, &meta),
    })
}

fn read(path: &str, offset: u64, len: u32) -> io::Result<FileReply> {
    let mut f = File::open(absolute(path)?)?;
    let size = f.metadata()?.len();
    f.seek(SeekFrom::Start(offset))?;
    let want = len.min(FILE_CHUNK_MAX) as usize;
    let mut buf = Vec::with_capacity(want);
    f.take(want as u64).read_to_end(&mut buf)?;
    let eof = buf.len() < want || offset + buf.len() as u64 >= size;
    Ok(FileReply::Data {
        data: b64::encode(&buf),
        eof,
    })
}

fn write(
    path: &str,
    offset: u64,
    data: &str,
    create: bool,
    overwrite: bool,
) -> io::Result<FileReply> {
    let p = absolute(path)?;
    let bytes = b64::decode(data)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "data is not base64"))?;
    if bytes.len() > FILE_CHUNK_MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "chunk too large",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    if create && overwrite {
        opts.create(true).truncate(true);
    } else if create {
        opts.create_new(true);
    }
    let mut f = opts.open(p)?;
    f.seek(SeekFrom::Start(offset))?;
    f.write_all(&bytes)?;
    Ok(FileReply::Done)
}

fn remove(path: &str, recursive: bool) -> io::Result<FileReply> {
    let p = absolute(path)?;
    if p.parent().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to remove a filesystem root",
        ));
    }
    let meta = fs::symlink_metadata(p)?;
    if meta.file_type().is_symlink() {
        // Never follow a link: remove the link itself (dir links need remove_dir on Windows).
        fs::remove_file(p).or_else(|_| fs::remove_dir(p))?;
    } else if meta.is_dir() {
        if recursive {
            fs::remove_dir_all(p)?
        } else {
            fs::remove_dir(p)?
        }
    } else {
        fs::remove_file(p)?;
    }
    Ok(FileReply::Done)
}

pub fn run(ctx: &Context, op: &FileOp) -> FileReply {
    let res = match op {
        FileOp::Home => Ok(FileReply::Home {
            home: ctx.home.clone(),
            roots: ctx.roots.clone(),
            separator: std::path::MAIN_SEPARATOR,
        }),
        FileOp::List { path } => list(path),
        FileOp::Stat { path } => stat(path),
        FileOp::Read { path, offset, len } => read(path, *offset, *len),
        FileOp::Write {
            path,
            offset,
            data,
            create,
            overwrite,
        } => write(path, *offset, data, *create, *overwrite),
        FileOp::Mkdir { path } => absolute(path)
            .and_then(fs::create_dir)
            .map(|()| FileReply::Done),
        FileOp::Remove { path, recursive } => remove(path, *recursive),
        FileOp::Rename { from, to } => absolute(from)
            .and_then(|f| fs::rename(f, absolute(to)?))
            .map(|()| FileReply::Done),
    };
    res.unwrap_or_else(|e| FileReply::Error {
        message: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_read_list_rename_remove() {
        let dir = std::env::temp_dir().join(format!("cc-files-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let ctx = Context {
            home: dir.display().to_string(),
            roots: vec![],
        };
        let p = |n: &str| dir.join(n).display().to_string();

        let w = |offset, data: &[u8], create, overwrite| {
            run(
                &ctx,
                &FileOp::Write {
                    path: p("a.bin"),
                    offset,
                    data: b64::encode(data),
                    create,
                    overwrite,
                },
            )
        };
        assert_eq!(w(0, b"hello ", true, false), FileReply::Done);
        assert_eq!(w(6, b"world", false, false), FileReply::Done);
        assert!(
            matches!(w(0, b"x", true, false), FileReply::Error { .. }),
            "create_new must fail"
        );

        let FileReply::Data { data, eof } = run(
            &ctx,
            &FileOp::Read {
                path: p("a.bin"),
                offset: 6,
                len: 100,
            },
        ) else {
            panic!()
        };
        assert_eq!(
            (b64::decode(&data).unwrap(), eof),
            (b"world".to_vec(), true)
        );
        let FileReply::Data { eof, .. } = run(
            &ctx,
            &FileOp::Read {
                path: p("a.bin"),
                offset: 0,
                len: 3,
            },
        ) else {
            panic!()
        };
        assert!(!eof);

        assert_eq!(
            run(&ctx, &FileOp::Mkdir { path: p("sub") }),
            FileReply::Done
        );
        assert_eq!(
            run(
                &ctx,
                &FileOp::Rename {
                    from: p("a.bin"),
                    to: p("sub/b.bin")
                }
            ),
            FileReply::Done
        );
        let FileReply::List { entries, .. } = run(&ctx, &FileOp::List { path: p("sub") }) else {
            panic!()
        };
        assert_eq!(
            (entries.len(), entries[0].name.as_str(), entries[0].size),
            (1, "b.bin", 11)
        );

        assert!(matches!(
            run(
                &ctx,
                &FileOp::Remove {
                    path: p("sub"),
                    recursive: false
                }
            ),
            FileReply::Error { .. }
        ));
        assert_eq!(
            run(
                &ctx,
                &FileOp::Remove {
                    path: p("sub"),
                    recursive: true
                }
            ),
            FileReply::Done
        );
        assert!(matches!(
            run(
                &ctx,
                &FileOp::List {
                    path: "relative".into()
                }
            ),
            FileReply::Error { .. }
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}
