extern crate core;
extern crate self as tunnel_fs_core;

#[path = "../../../crates/tunnel-fs-core/src/capability.rs"]
pub mod capability;
pub use capability::Primitive;

mod error {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum SessionError {
        FlagNotInProfile,
    }
}

#[path = "../../../crates/tunnel-fs-ninep/src/flags.rs"]
mod flags;

use flags::{
    O_ACCMODE, O_APPEND, O_DIRECTORY, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, OPEN_FLAGS_ALLOWED,
    Primitives, SETATTR_ALLOWED, SETATTR_ATIME, SETATTR_ATIME_SET, SETATTR_MODE, SETATTR_MTIME,
    SETATTR_MTIME_SET, SETATTR_SIZE, open_primitives, setattr_primitives,
};

#[kani::proof]
#[kani::unwind(8)]
fn open_flags_refuse_unsupported_combinations() {
    let raw_flags: u32 = kani::any();
    let is_directory: bool = kani::any();
    let access = raw_flags & O_ACCMODE;
    let writing = access == O_WRONLY || access == O_RDWR;
    let mutating = writing || raw_flags & (O_TRUNC | O_APPEND) != 0;
    let directory = is_directory || raw_flags & O_DIRECTORY != 0;
    let refused = raw_flags & !OPEN_FLAGS_ALLOWED != 0
        || access == O_ACCMODE
        || (directory && mutating)
        || (!writing && raw_flags & (O_TRUNC | O_APPEND) != 0);

    let result = open_primitives(raw_flags, is_directory);
    assert_eq!(result.is_err(), refused);
    if let Ok(primitives) = result {
        if directory {
            assert_eq!(primitives, Primitives::one(Primitive::OpenDir));
        } else {
            let expects_read = access == O_RDONLY || access == O_RDWR;
            let expects_write = writing;
            let expects_truncate = raw_flags & O_TRUNC != 0;
            assert_eq!(
                primitives.iter().any(|item| item == Primitive::OpenRead),
                expects_read
            );
            assert_eq!(
                primitives.iter().any(|item| item == Primitive::OpenWrite),
                expects_write
            );
            assert_eq!(
                primitives
                    .iter()
                    .any(|item| item == Primitive::OpenTruncate),
                expects_truncate
            );
            assert_eq!(
                primitives.len(),
                usize::from(expects_read)
                    + usize::from(expects_write)
                    + usize::from(expects_truncate)
            );
        }
    }

    kani::cover!(raw_flags & !OPEN_FLAGS_ALLOWED != 0);
    kani::cover!(directory && mutating);
    kani::cover!(!refused && raw_flags & O_TRUNC != 0);
    kani::cover!(!refused && directory);
}

#[kani::proof]
#[kani::unwind(8)]
fn setattr_mask_is_decomposed_without_unsupported_fields() {
    let valid: u32 = kani::any();
    let result = setattr_primitives(valid);
    let accepted = valid != 0 && valid & !SETATTR_ALLOWED == 0;
    assert_eq!(result.is_ok(), accepted);
    if let Ok(primitives) = result {
        let expects_mode = valid & SETATTR_MODE != 0;
        let expects_size = valid & SETATTR_SIZE != 0;
        let expects_times =
            valid & (SETATTR_ATIME | SETATTR_MTIME | SETATTR_ATIME_SET | SETATTR_MTIME_SET) != 0;
        assert_eq!(
            primitives.iter().any(|item| item == Primitive::SetattrMode),
            expects_mode
        );
        assert_eq!(
            primitives.iter().any(|item| item == Primitive::SetattrSize),
            expects_size
        );
        assert_eq!(
            primitives
                .iter()
                .any(|item| item == Primitive::SetattrTimes),
            expects_times
        );
        assert_eq!(
            primitives.len(),
            usize::from(expects_mode) + usize::from(expects_size) + usize::from(expects_times)
        );
    }

    kani::cover!(valid == 0);
    kani::cover!(valid != 0 && valid & !SETATTR_ALLOWED != 0);
    kani::cover!(accepted && valid & SETATTR_MODE != 0);
    kani::cover!(accepted && valid & SETATTR_SIZE != 0);
    kani::cover!(
        accepted
            && valid & (SETATTR_ATIME | SETATTR_MTIME | SETATTR_ATIME_SET | SETATTR_MTIME_SET) != 0
    );
}
