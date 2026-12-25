//! A single relay's proof, kept on its own disk, that Redis restarted with
//! everything it had acknowledged (T3C-47).
//!
//! A serving relay proves that with the continuity tokens it holds in memory
//! (`lane.rs`).  A relay that starts after Redis restarted has only this file.
//! It names every token that Redis may hold if Redis lost nothing, and it is
//! written before a token is sent, so there is no moment at which the relay
//! can stop and leave a file that disagrees with a sound Redis.
//!
//! It proves what the tokens prove and no more: a Redis older than the last
//! token is refused, and a promoted replica may not be.  Whatever changes the
//! catalog while no relay renews the token has to remove the file first
//! ([`RestartWitness::forget`]), or a copy of Redis from before that change
//! would still match.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const HEADER: &str = "agentuplink redis restart witness 1";
const MAX_BYTES: u64 = 4096;
const TOKEN_LENGTH: usize = 32;

/// The file's place.  Its directory must exist.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestartWitness {
    path: PathBuf,
}

impl RestartWitness {
    #[must_use]
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The tokens in the file.  `None` if there is none, or it is not whole:
    /// either way nothing is proven.
    pub(super) fn load(&self) -> io::Result<Option<Vec<String>>> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(MAX_BYTES).read_to_end(&mut bytes)?;
        Ok(String::from_utf8(bytes).ok().and_then(|text| parse(&text)))
    }

    /// Replace the file, and return once it would survive a power loss.
    pub(super) fn save(&self, tokens: &[String]) -> io::Result<()> {
        let mut name = self.path.file_name().unwrap_or_default().to_owned();
        name.push(".new");
        let new = self.path.with_file_name(name);
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&new)?;
        file.write_all(render(tokens).as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&new, &self.path)?;
        self.sync_directory()
    }

    /// Remove the proof: the next Redis restart needs an operator, unless a
    /// relay that serves writes a new one before it.
    ///
    /// # Errors
    /// The file is there and cannot be removed.
    pub fn forget(&self) -> io::Result<()> {
        // First, because a file system that takes no writes refuses to remove
        // even what is not there.
        if let Err(error) = fs::symlink_metadata(&self.path)
            && error.kind() == io::ErrorKind::NotFound
        {
            return Ok(());
        }
        match fs::remove_file(&self.path) {
            Ok(()) => self.sync_directory(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    #[cfg(unix)]
    fn sync_directory(&self) -> io::Result<()> {
        let directory = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        File::open(directory)?.sync_all()
    }

    #[cfg(not(unix))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn sync_directory(&self) -> io::Result<()> {
        Ok(())
    }
}

/// The last line says how many tokens there are, so half a file is none.
fn render(tokens: &[String]) -> String {
    let mut text = format!("{HEADER}\n");
    for token in tokens {
        text.push_str(token);
        text.push('\n');
    }
    text.push_str(&format!("tokens {}\n", tokens.len()));
    text
}

fn parse(text: &str) -> Option<Vec<String>> {
    let mut lines = text.strip_suffix('\n')?.split('\n');
    if lines.next()? != HEADER {
        return None;
    }
    let count = lines.next_back()?.strip_prefix("tokens ")?;
    let tokens: Vec<String> = lines.map(str::to_owned).collect();
    let whole = count == tokens.len().to_string()
        && !tokens.is_empty()
        && tokens.iter().all(|token| {
            token.len() == TOKEN_LENGTH && token.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
    whole.then_some(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(digit: char) -> String {
        digit.to_string().repeat(TOKEN_LENGTH)
    }

    #[test]
    fn a_file_is_whole_or_proves_nothing() {
        let tokens = vec![token('a'), token('1')];
        let text = render(&tokens);
        assert_eq!(parse(&text), Some(tokens));
        for end in 0..text.len() {
            assert_eq!(parse(&text[..end]), None, "{end}");
        }
        for wrong in [
            render(&[]),
            render(&["short".to_owned()]),
            text.replace("witness 1", "witness 2"),
            text.replace("tokens 2", "tokens 3"),
        ] {
            assert_eq!(parse(&wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_file_is_replaced_kept_private_and_removed() {
        let directory =
            std::env::temp_dir().join(format!("witness-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&directory).unwrap();
        let witness = RestartWitness::at(directory.join("proof"));
        assert_eq!(witness.load().unwrap(), None);
        witness.forget().unwrap();
        for tokens in [vec![token('a')], vec![token('b'), token('c')]] {
            witness.save(&tokens).unwrap();
            assert_eq!(witness.load().unwrap(), Some(tokens));
        }
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(witness.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        witness.forget().unwrap();
        assert_eq!(witness.load().unwrap(), None);
        fs::remove_dir(&directory).unwrap();
        assert!(witness.save(&[token('a')]).is_err());
    }
}
