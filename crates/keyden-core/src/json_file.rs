//! Small JSON files that hold broker state.
//!
//! One implementation, because the details matter: a file that exists but
//! cannot be read must stop the broker. Treating it as empty would forget
//! who is disabled or what was revoked. And the file is private from the
//! moment it is created.

use serde::{de::DeserializeOwned, Serialize};
use std::io;
use std::path::Path;

/// Read `path`. A missing or empty file is the default value.
pub fn load<T: DeserializeOwned + Default>(path: &Path) -> io::Result<T> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(e),
    };
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Replace `path` in one step, readable only by this user.
pub fn save<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let text = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    crate::home::write_private_atomic(path, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_file_counts_as_empty() {
        let dir = std::env::temp_dir().join(format!("keyden-json-{}", uuid::Uuid::now_v7()));
        let path = dir.join("list.json");
        assert_eq!(load::<Vec<String>>(&path).unwrap(), Vec::<String>::new());
        save(&path, &vec!["a"]).unwrap();
        assert_eq!(load::<Vec<String>>(&path).unwrap(), ["a"]);
        std::fs::write(&path, "[\"a").unwrap();
        assert!(load::<Vec<String>>(&path).is_err());
        // A directory exists and cannot be read as a file.
        assert!(load::<Vec<String>>(&dir).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            save(&path, &1).unwrap();
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
