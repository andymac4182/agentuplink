extern crate core;
extern crate self as rustix;
extern crate self as tunnel_fs_core;

#[path = "../../../crates/tunnel-fs-core/src/capability.rs"]
pub mod capability;
pub use capability::Primitive;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsErrorCode {
    Enoent,
    Eacces,
    Eperm,
    Erofs,
    Eexist,
    Enotdir,
    Eisdir,
    Enotempty,
    Eloop,
    Exdev,
    Enotsup,
    Efbig,
    Enametoolong,
    Einval,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    NotStarted,
    Failed,
    Partial,
    Unknown,
}

impl Outcome {
    pub const fn merge(self, later: Self) -> Self {
        use Outcome::{Failed, NotStarted, Partial, Unknown};
        match (self, later) {
            (Unknown, _) | (_, Unknown) => Unknown,
            (Partial, _) | (_, Partial) => Partial,
            (Failed, _) | (_, Failed) => Failed,
            (NotStarted, NotStarted) => NotStarted,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    Filesystem { code: FsErrorCode, outcome: Outcome },
}

impl FsError {
    pub const fn refused(code: FsErrorCode) -> Self {
        Self::Filesystem {
            code,
            outcome: Outcome::NotStarted,
        }
    }

    pub const fn code(self) -> FsErrorCode {
        match self {
            Self::Filesystem { code, .. } => code,
        }
    }

    pub const fn outcome(self) -> Outcome {
        match self {
            Self::Filesystem { outcome, .. } => outcome,
        }
    }
}

pub mod io {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Errno(i32);

    #[allow(non_upper_case_globals)]
    impl Errno {
        pub const NOENT: Self = Self(1);
        pub const ACCESS: Self = Self(2);
        pub const PERM: Self = Self(3);
        pub const ROFS: Self = Self(4);
        pub const EXIST: Self = Self(5);
        pub const NOTDIR: Self = Self(6);
        pub const ISDIR: Self = Self(7);
        pub const NOTEMPTY: Self = Self(8);
        pub const LOOP: Self = Self(9);
        pub const XDEV: Self = Self(10);
        pub const NOTSUP: Self = Self(11);
        pub const OPNOTSUPP: Self = Self(12);
        pub const FBIG: Self = Self(13);
        pub const NAMETOOLONG: Self = Self(14);
    }
}

pub mod fs {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FileType {
        Directory,
        RegularFile,
        Symlink,
        Fifo,
        Socket,
        CharacterDevice,
        BlockDevice,
        Unknown,
    }

    impl FileType {
        pub fn from_raw_mode(mode: u32) -> Self {
            // Match rustix's FileType::from_raw_mode: inspect POSIX S_IFMT.
            // These values are shared by the Unix targets supported here.
            match mode & 0o170000 {
                0o100000 => Self::RegularFile,
                0o040000 => Self::Directory,
                0o120000 => Self::Symlink,
                0o010000 => Self::Fifo,
                0o140000 => Self::Socket,
                0o020000 => Self::CharacterDevice,
                0o060000 => Self::BlockDevice,
                _ => Self::Unknown,
            }
        }
    }

    pub struct Stat {
        pub st_dev: u64,
        pub st_ino: u64,
        pub st_nlink: u64,
        pub st_mode: u32,
    }
}

#[path = "../../../crates/tunnel-fs-host/src/identity.rs"]
mod identity;
#[path = "../../../crates/tunnel-fs-host/src/policy.rs"]
mod policy;

use identity::{FileIdentity, FileKind};
#[kani::proof]
fn hard_link_rule_matches_identity_and_primitive() {
    let primitive = Primitive::ALL[(kani::any::<u8>() as usize) % Primitive::ALL.len()];
    let mode: u32 = kani::any();
    let links: u64 = kani::any();
    let hard_links_advertised: bool = kani::any();
    let identity = FileIdentity::from_stat(&fs::Stat {
        st_dev: kani::any(),
        st_ino: kani::any(),
        st_nlink: links,
        st_mode: mode,
    });

    let is_size_changing = matches!(
        primitive,
        Primitive::OpenWrite | Primitive::OpenTruncate | Primitive::SetattrSize
    );
    let is_regular_file = mode & 0o170000 == 0o100000;
    let multiply_linked = is_regular_file && links > 1;
    let refused = !hard_links_advertised && is_size_changing && multiply_linked;
    let result = policy::check_hard_link_write(primitive, identity, hard_links_advertised);

    assert_eq!(policy::is_size_changing(primitive), is_size_changing);
    assert_eq!(identity.kind() == FileKind::RegularFile, is_regular_file);
    assert_eq!(identity.is_multiply_linked_file(), multiply_linked);
    assert_eq!(result.is_err(), refused);
    if refused {
        let error = result.unwrap_err();
        assert_eq!(error.code(), FsErrorCode::Eperm);
        assert_eq!(error.outcome(), Outcome::NotStarted);
    } else {
        assert!(result.is_ok());
    }

    kani::cover!(refused);
    kani::cover!(hard_links_advertised && is_size_changing && multiply_linked);
    kani::cover!(is_regular_file && links > 1 && !is_size_changing);
    kani::cover!(mode & 0o170000 == 0o040000 && links > 1 && is_size_changing);
}
