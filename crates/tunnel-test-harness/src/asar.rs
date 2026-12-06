//! A minimal writer for Electron's asar archive format, for the packaged
//! variant of the Electron gate (task row E1-17).
//!
//! Why not `@electron/asar`, `@electron/packager` or electron-builder: each
//! of them, at the versions current when this was written, brings packages
//! licensed `BlueOak-1.0.0` (`glob`, `minimatch`, `minipass`, ...), which
//! `deny.toml` does not allow, and the older majors that avoid it carry open
//! advisories.  The format is small, so the gate writes it with no new
//! dependency.  What reads the archive in the gate is Electron itself.
//!
//! The format, as `@electron/asar` writes it and Electron's `asar::Archive`
//! reads it:
//!
//! ```text
//! u32 LE  4                      payload size of the first pickle
//! u32 LE  H                      byte length of the header pickle
//! u32 LE  H - 4                  payload size of the header pickle
//! u32 LE  J                      byte length of the JSON index
//! J bytes                        the JSON index, zero-padded to 4 bytes
//! ...                            file contents, back to back
//! ```
//!
//! The index is `{"files": {name: entry}}`.  A directory is
//! `{"files": {...}}`; a packed file is `{"size", "offset", "integrity"}`
//! with the offset, a decimal string, counted from the end of the header; an
//! unpacked file is `{"size", "unpacked": true, "integrity"}` and its bytes
//! are at the same relative path under `<archive>.unpacked`, which is where
//! Electron's patched `fs` and `process.dlopen` look for it.  An executable
//! cannot be mapped from inside an archive, so a native addon must be
//! unpacked.
//!
//! A file with the owner's execute bit also carries `"executable": true`
//! (never on Windows, as in `@electron/asar`).  Symbolic links are refused.
//! The `integrity` blocks are written as `@electron/asar` writes them, but
//! nothing here turns on the fuse that makes Electron check them.
//!
//! Checked once by hand against `@electron/asar` 4.3.4 (`asar pack --unpack
//! "*.node"` on the gate's application, macOS): the two indexes are equal as
//! JSON, offsets included, the bytes after the header and under `.unpacked`
//! are equal, and `asar extract` of this writer's archive gives back the
//! source tree.  That check is not a test:
//! it would need the dependency this module exists to avoid.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The block size of `@electron/asar`'s integrity records.
const INTEGRITY_BLOCK: usize = 4 * 1024 * 1024;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn integrity(contents: &[u8]) -> Value {
    let blocks: Vec<String> = if contents.is_empty() {
        vec![hex(&Sha256::digest(contents))]
    } else {
        contents
            .chunks(INTEGRITY_BLOCK)
            .map(|block| hex(&Sha256::digest(block)))
            .collect()
    };
    json!({
        "algorithm": "SHA256",
        "hash": hex(&Sha256::digest(contents)),
        "blockSize": INTEGRITY_BLOCK,
        "blocks": blocks,
    })
}

/// Whether the file has the owner's execute bit.
#[cfg(unix)]
fn executable(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    Ok(fs::metadata(path)?.permissions().mode() & 0o100 != 0)
}

/// Windows has no execute bit; `@electron/asar` writes no flag there.
#[cfg(not(unix))]
fn executable(_path: &Path) -> io::Result<bool> {
    Ok(false)
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// The path of the directory that holds `archive`'s unpacked files.
#[must_use]
pub fn unpacked_directory(archive: &Path) -> PathBuf {
    let mut name = archive.as_os_str().to_owned();
    name.push(".unpacked");
    PathBuf::from(name)
}

/// One directory's index.  `relative` is the directory's path inside the
/// archive, as its components.
fn index_directory(
    directory: &Path,
    relative: &[String],
    unpacked: &Path,
    unpack: &dyn Fn(&[String]) -> bool,
    body: &mut Vec<u8>,
) -> io::Result<Value> {
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|name| {
            invalid(format!(
                "{} holds a name that is not Unicode: {name:?}",
                directory.display()
            ))
        })?;
        names.push((name, entry.file_type()?));
    }
    names.sort_by(|left, right| left.0.cmp(&right.0));

    let mut files = Map::new();
    for (name, kind) in names {
        let path = directory.join(&name);
        let mut inside = relative.to_vec();
        inside.push(name.clone());
        let entry = if kind.is_dir() {
            index_directory(&path, &inside, unpacked, unpack, body)?
        } else if kind.is_file() {
            let contents = fs::read(&path)?;
            let mut entry = Map::new();
            entry.insert("size".to_owned(), json!(contents.len()));
            entry.insert("integrity".to_owned(), integrity(&contents));
            if executable(&path)? {
                entry.insert("executable".to_owned(), json!(true));
            }
            if unpack(&inside) {
                let target = inside
                    .iter()
                    .fold(unpacked.to_path_buf(), |path, part| path.join(part));
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                // `fs::copy`, not a write of `contents`: it keeps the mode.
                fs::copy(&path, &target)?;
                entry.insert("unpacked".to_owned(), json!(true));
            } else {
                entry.insert("offset".to_owned(), json!(body.len().to_string()));
                body.extend_from_slice(&contents);
            }
            Value::Object(entry)
        } else {
            return Err(invalid(format!(
                "{} is neither a file nor a directory; links are not packed",
                path.display()
            )));
        };
        files.insert(name, entry);
    }
    Ok(json!({ "files": files }))
}

fn length(value: usize) -> io::Result<[u8; 4]> {
    u32::try_from(value)
        .map(u32::to_le_bytes)
        .map_err(|_| invalid(format!("{value} bytes do not fit the archive header")))
}

/// Pack the directory `source` into the asar archive `archive`.  A file for
/// which `unpack` answers true -- it is given the file's path inside the
/// archive, as components -- is copied under [`unpacked_directory`] instead
/// and only named in the archive.
///
/// # Errors
///
/// Any file-system error; a name that is not Unicode; anything in `source`
/// that is neither a file nor a directory.
pub fn pack(source: &Path, archive: &Path, unpack: &dyn Fn(&[String]) -> bool) -> io::Result<()> {
    let mut body = Vec::new();
    let index = index_directory(source, &[], &unpacked_directory(archive), unpack, &mut body)?;
    let index = index.to_string().into_bytes();
    let padded = index.len().div_ceil(4) * 4;

    // The header pickle: its payload size, then the string and its padding.
    let mut header = Vec::with_capacity(8 + padded);
    header.extend_from_slice(&length(4 + padded)?);
    header.extend_from_slice(&length(index.len())?);
    header.extend_from_slice(&index);
    header.resize(8 + padded, 0);

    let mut file = Vec::with_capacity(8 + header.len() + body.len());
    file.extend_from_slice(&length(4)?);
    file.extend_from_slice(&length(header.len())?);
    file.extend_from_slice(&header);
    file.extend_from_slice(&body);
    fs::write(archive, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u32_at(bytes: &[u8], at: usize) -> usize {
        u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes")) as usize
    }

    /// The archive read back by the layout in the module documentation: the
    /// packed files are where the index says, the unpacked one is only
    /// named, and its bytes are beside the archive.
    #[test]
    fn a_packed_tree_reads_back_and_the_unpacked_file_is_beside_the_archive() {
        let work = tempfile::tempdir().expect("work directory");
        let source = work.path().join("app");
        fs::create_dir_all(source.join("node_modules/pkg")).expect("tree");
        fs::write(source.join("main.js"), b"main").expect("main.js");
        fs::write(source.join("node_modules/pkg/index.js"), b"index!").expect("index.js");
        fs::write(source.join("node_modules/pkg/addon.node"), b"native").expect("addon");
        fs::write(source.join("empty"), b"").expect("empty");
        let archive = work.path().join("app.asar");
        pack(&source, &archive, &|path| {
            path.last().is_some_and(|name| name.ends_with(".node"))
        })
        .expect("pack");

        let bytes = fs::read(&archive).expect("archive");
        assert_eq!(u32_at(&bytes, 0), 4);
        let header = u32_at(&bytes, 4);
        assert_eq!(u32_at(&bytes, 8), header - 4);
        let json = u32_at(&bytes, 12);
        assert_eq!(header, 8 + json.div_ceil(4) * 4);
        let index: Value = serde_json::from_slice(&bytes[16..16 + json]).expect("index");
        let body = &bytes[8 + header..];
        let packed = |entry: &Value| {
            let offset: usize = entry["offset"]
                .as_str()
                .expect("offset")
                .parse()
                .expect("a number");
            let size = usize::try_from(entry["size"].as_u64().expect("size")).expect("size");
            body[offset..offset + size].to_vec()
        };
        assert_eq!(packed(&index["files"]["main.js"]), b"main");
        assert_eq!(packed(&index["files"]["empty"]), b"");
        let package = &index["files"]["node_modules"]["files"]["pkg"]["files"];
        assert_eq!(packed(&package["index.js"]), b"index!");
        assert_eq!(body.len(), "main".len() + "index!".len());
        let addon = &package["addon.node"];
        assert_eq!(addon["unpacked"], true);
        assert_eq!(addon["size"], 6);
        assert!(addon.get("offset").is_none());
        assert!(addon.get("executable").is_none());
        assert!(package["index.js"].get("unpacked").is_none());
        assert_eq!(
            addon["integrity"]["hash"],
            hex(&Sha256::digest(b"native")).as_str()
        );
        let unpacked = unpacked_directory(&archive);
        assert_eq!(
            fs::read(unpacked.join("node_modules/pkg/addon.node")).expect("unpacked addon"),
            b"native"
        );
        assert!(!unpacked.join("main.js").exists());
        assert!(!unpacked.join("node_modules/pkg/index.js").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_refused() {
        let work = tempfile::tempdir().expect("work directory");
        let source = work.path().join("app");
        fs::create_dir(&source).expect("tree");
        fs::write(source.join("main.js"), b"main").expect("main.js");
        std::os::unix::fs::symlink("main.js", source.join("link.js")).expect("link");
        let error = pack(&source, &work.path().join("app.asar"), &|_| false).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
