//! Log file for runs without a console (the Windows service): `agent.log` in
//! the state directory's `logs` folder, rotated to `agent.log.1` at 10 MiB.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const MAX_SIZE: u64 = 10 * 1024 * 1024;

struct Inner {
    path: PathBuf,
    file: File,
    size: u64,
}

#[derive(Clone)]
pub struct LogFile(Arc<Mutex<Inner>>);

impl LogFile {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let logs = dir.join("logs");
        fs::create_dir_all(&logs)?;
        let path = logs.join("agent.log");
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self(Arc::new(Mutex::new(Inner { path, file, size }))))
    }
}

impl Inner {
    fn rotate(&mut self) -> io::Result<()> {
        let old = self.path.with_extension("log.1");
        let _ = fs::remove_file(&old);
        fs::rename(&self.path, &old)?;
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.size = 0;
        Ok(())
    }
}

impl Write for LogFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if inner.size + buf.len() as u64 > MAX_SIZE {
            let _ = inner.rotate();
        }
        inner.file.write_all(buf)?;
        inner.size += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .file
            .flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogFile {
    type Writer = LogFile;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_at_the_size_limit() {
        let dir = std::env::temp_dir().join(format!("cc-log-{}", uuid::Uuid::new_v4()));
        let mut log = LogFile::open(&dir).unwrap();
        let line = vec![b'x'; 1024 * 1024];
        for _ in 0..11 {
            log.write_all(&line).unwrap();
        }
        let logs = dir.join("logs");
        assert_eq!(
            fs::metadata(logs.join("agent.log.1")).unwrap().len(),
            10 * 1024 * 1024
        );
        assert_eq!(
            fs::metadata(logs.join("agent.log")).unwrap().len(),
            1024 * 1024
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
