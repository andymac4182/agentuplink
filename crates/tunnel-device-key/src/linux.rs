//! Linux TPM 2.0 P-256 signing-key provider.
//!
//! This provider deliberately uses the distro-installed `tpm2-tools` command
//! line at fixed absolute paths.  It talks only to the kernel resource-manager
//! device (`/dev/tpmrm0`); neither a caller-provided TCTI nor a software key
//! fallback is accepted. The opaque reference contains only TPM-wrapped child
//! public/private blobs and the expected public key, never a persistent handle.

use super::Error;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::{Builder, TempDir};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const TPM_DEVICE: &str = "/dev/tpmrm0";
const HARDWARE_TCTI: &str = "device:/dev/tpmrm0";
#[cfg(test)]
const SWTPM_TCTI: &str = "swtpm:host=127.0.0.1,port=2321";
const TEMP_ROOT: &str = "/tmp";
const TOOL_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

const MAX_REFERENCE_BYTES: usize = 8 * 1024;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_TOOL_FILE_BYTES: usize = 64 * 1024;
const MAX_BLOB_BYTES: usize = 8 * 1024;

const REFERENCE_MAGIC: &[u8] = b"AGENTUPLINK-TPM2-P256-BLOBS\0";
const REFERENCE_VERSION: u8 = 1;
const PUBLIC_KEY_BYTES: usize = 65;

const TPM_ALG_SHA256: u16 = 0x000b;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ECC_NIST_P256: u16 = 0x0003;

const TPMA_OBJECT_FIXED_TPM: u32 = 1 << 1;
const TPMA_OBJECT_FIXED_PARENT: u32 = 1 << 4;
const TPMA_OBJECT_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const TPMA_OBJECT_USER_WITH_AUTH: u32 = 1 << 6;
const TPMA_OBJECT_SIGN_ENCRYPT: u32 = 1 << 18;
const EXPECTED_OBJECT_ATTRIBUTES: u32 = TPMA_OBJECT_FIXED_TPM
    | TPMA_OBJECT_FIXED_PARENT
    | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
    | TPMA_OBJECT_USER_WITH_AUTH
    | TPMA_OBJECT_SIGN_ENCRYPT;

const STORAGE_PARENT_ATTRIBUTES: &str =
    "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt";
const STORAGE_PARENT_ALGORITHM: &str = "rsa2048:null:aes128cfb";
const CHILD_ALGORITHM: &str = "ecc256:ecdsa-sha256:null";
const CHILD_ATTRIBUTES: &str = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign";

#[derive(Clone, Copy)]
enum Tool {
    CreatePrimary,
    Create,
    FlushContext,
    Load,
    ReadPublic,
    Sign,
}

impl Tool {
    fn path(self) -> &'static str {
        match self {
            Self::CreatePrimary => "/usr/bin/tpm2_createprimary",
            Self::Create => "/usr/bin/tpm2_create",
            Self::FlushContext => "/usr/bin/tpm2_flushcontext",
            Self::Load => "/usr/bin/tpm2_load",
            Self::ReadPublic => "/usr/bin/tpm2_readpublic",
            Self::Sign => "/usr/bin/tpm2_sign",
        }
    }
}

/// A TPM-wrapped child key and the public key expected after loading it.
///
/// The storage parent is recreated from its fixed template for each operation.
/// Only the child blobs are retained, so enrollment never allocates a global
/// persistent TPM slot and separate calls to `create` produce distinct keys.
pub(super) struct Key {
    child_public: Vec<u8>,
    child_private: Zeroizing<Vec<u8>>,
    public: [u8; PUBLIC_KEY_BYTES],
}

impl Key {
    /// Create a fresh non-duplicable TPM-wrapped P-256 signing key.
    pub(super) fn create() -> Result<(Self, Vec<u8>), Error> {
        Self::create_with_tcti(HARDWARE_TCTI, true)
    }

    /// Reopen a key from the provider-specific opaque reference.
    pub(super) fn open(reference: &[u8]) -> Result<Self, Error> {
        Self::open_with_tcti(reference, HARDWARE_TCTI, true)
    }

    /// Return the uncompressed SEC1 P-256 public key.
    pub(super) fn public_key(&self) -> Result<Vec<u8>, Error> {
        self.public_key_with_tcti(HARDWARE_TCTI, true)
    }

    /// Sign a message with SHA-256 ECDSA in the TPM and return strict DER.
    pub(super) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_with_tcti(message, HARDWARE_TCTI, true)
    }

    fn create_with_tcti(
        tcti: &'static str,
        require_hardware: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        let directory = temporary_directory()?;
        let primary_context = create_storage_parent(&directory, tcti, require_hardware)?;
        let child_public_path = directory.path().join("child.create.pub");
        let child_private_path = directory.path().join("child.create.priv");

        let result = (|| {
            run_tool_with_tcti(
                Tool::Create,
                &[
                    arg("-C"),
                    path_arg(&primary_context),
                    arg("-G"),
                    arg(CHILD_ALGORITHM),
                    arg("-g"),
                    arg("sha256"),
                    arg("-a"),
                    arg(CHILD_ATTRIBUTES),
                    arg("-u"),
                    path_arg(&child_public_path),
                    arg("-r"),
                    path_arg(&child_private_path),
                ],
                tcti,
                require_hardware,
            )?;

            let child_public = read_bounded(&child_public_path, MAX_BLOB_BYTES)?;
            let child_private = Zeroizing::new(read_bounded(&child_private_path, MAX_BLOB_BYTES)?);
            if child_public.is_empty() || child_private.is_empty() {
                return Err(Error::OperationFailed);
            }

            let child_context = load_child(
                &directory,
                &primary_context,
                &child_public,
                child_private.as_slice(),
                tcti,
                require_hardware,
            )?;
            let info = inspect_handle(&directory, &child_context, tcti, require_hardware)?;
            validate_public_info(&info)?;
            let reference =
                encode_reference(&child_public, child_private.as_slice(), &info.public)?;
            Ok((
                Self {
                    child_public,
                    child_private,
                    public: info.public,
                },
                reference,
            ))
        })();
        wipe_file(&child_private_path);
        result
    }

    fn open_with_tcti(
        reference: &[u8],
        tcti: &'static str,
        require_hardware: bool,
    ) -> Result<Self, Error> {
        let parsed = parse_reference(reference)?;
        let directory = temporary_directory()?;
        let primary_context = create_storage_parent(&directory, tcti, require_hardware)?;
        let child_context = load_child(
            &directory,
            &primary_context,
            &parsed.child_public,
            parsed.child_private.as_slice(),
            tcti,
            require_hardware,
        )?;
        let info = inspect_handle(&directory, &child_context, tcti, require_hardware)?;
        if !public_info_matches(&info, &parsed.public) {
            return Err(Error::InvalidReference);
        }
        Ok(Self {
            child_public: parsed.child_public,
            child_private: parsed.child_private,
            public: parsed.public,
        })
    }

    fn public_key_with_tcti(
        &self,
        tcti: &'static str,
        require_hardware: bool,
    ) -> Result<Vec<u8>, Error> {
        let directory = temporary_directory()?;
        let primary_context = create_storage_parent(&directory, tcti, require_hardware)?;
        let child_context = load_child(
            &directory,
            &primary_context,
            &self.child_public,
            self.child_private.as_slice(),
            tcti,
            require_hardware,
        )?;
        let info = inspect_handle(&directory, &child_context, tcti, require_hardware)?;
        validate_public_info(&info)?;
        if !public_info_matches(&info, &self.public) {
            return Err(Error::OperationFailed);
        }
        Ok(self.public.to_vec())
    }

    fn sign_with_tcti(
        &self,
        message: &[u8],
        tcti: &'static str,
        require_hardware: bool,
    ) -> Result<Vec<u8>, Error> {
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(Error::OperationFailed);
        }

        let directory = temporary_directory()?;
        let primary_context = create_storage_parent(&directory, tcti, require_hardware)?;
        let child_context = load_child(
            &directory,
            &primary_context,
            &self.child_public,
            self.child_private.as_slice(),
            tcti,
            require_hardware,
        )?;
        let info = inspect_handle(&directory, &child_context, tcti, require_hardware)?;
        validate_public_info(&info)?;
        if !public_info_matches(&info, &self.public) {
            return Err(Error::OperationFailed);
        }

        let message_path = directory.path().join("message.bin");
        let signature_path = directory.path().join("signature.bin");
        write_bounded(&message_path, message, MAX_MESSAGE_BYTES)?;

        let result = run_tool_with_tcti(
            Tool::Sign,
            &[
                arg("-c"),
                path_arg(&child_context),
                arg("-g"),
                arg("sha256"),
                arg("-s"),
                arg("ecdsa"),
                arg("-f"),
                arg("plain"),
                arg("-o"),
                path_arg(&signature_path),
                path_arg(&message_path),
            ],
            tcti,
            require_hardware,
        );
        wipe_file(&message_path);
        result?;

        let signature = Zeroizing::new(read_bounded(&signature_path, 128)?);
        validate_ecdsa_der(signature.as_slice())?;
        Ok(signature.to_vec())
    }
}

struct PublicInfo {
    public: [u8; PUBLIC_KEY_BYTES],
    attributes_valid: bool,
}

fn create_storage_parent(
    directory: &TempDir,
    tcti: &'static str,
    require_hardware: bool,
) -> Result<PathBuf, Error> {
    let primary_context = directory.path().join("primary.ctx");
    run_tool_with_tcti(
        Tool::CreatePrimary,
        &[
            arg("-C"),
            arg("o"),
            arg("-G"),
            arg(STORAGE_PARENT_ALGORITHM),
            arg("-g"),
            arg("sha256"),
            arg("-a"),
            arg(STORAGE_PARENT_ATTRIBUTES),
            arg("-c"),
            path_arg(&primary_context),
        ],
        tcti,
        require_hardware,
    )?;
    Ok(primary_context)
}

fn load_child(
    directory: &TempDir,
    primary_context: &Path,
    child_public: &[u8],
    child_private: &[u8],
    tcti: &'static str,
    require_hardware: bool,
) -> Result<PathBuf, Error> {
    if child_public.is_empty()
        || child_public.len() > MAX_BLOB_BYTES
        || child_private.is_empty()
        || child_private.len() > MAX_BLOB_BYTES
    {
        return Err(Error::InvalidReference);
    }

    let public_path = directory.path().join("child.load.pub");
    let private_path = directory.path().join("child.load.priv");
    let child_context = directory.path().join("child.ctx");
    let result = (|| {
        write_bounded(&public_path, child_public, MAX_BLOB_BYTES)?;
        write_bounded(&private_path, child_private, MAX_BLOB_BYTES)?;
        run_tool_with_tcti(
            Tool::Load,
            &[
                arg("-C"),
                path_arg(primary_context),
                arg("-u"),
                path_arg(&public_path),
                arg("-r"),
                path_arg(&private_path),
                arg("-c"),
                path_arg(&child_context),
            ],
            tcti,
            require_hardware,
        )
    })();
    wipe_file(&private_path);
    result.map(|()| child_context)
}

fn inspect_handle(
    directory: &TempDir,
    handle_path: &Path,
    tcti: &'static str,
    require_hardware: bool,
) -> Result<PublicInfo, Error> {
    let der_path = directory.path().join("public.der");
    run_tool_with_tcti(
        Tool::ReadPublic,
        &[
            arg("-c"),
            path_arg(handle_path),
            arg("-o"),
            path_arg(&der_path),
            arg("-f"),
            arg("der"),
        ],
        tcti,
        require_hardware,
    )?;
    let der = read_bounded(&der_path, MAX_TOOL_FILE_BYTES)?;
    let public = parse_public_der(&der).ok_or(Error::OperationFailed)?;

    let tpmt_path = directory.path().join("public.tpmt");
    run_tool_with_tcti(
        Tool::ReadPublic,
        &[
            arg("-c"),
            path_arg(handle_path),
            arg("-o"),
            path_arg(&tpmt_path),
            arg("-f"),
            arg("tpmt"),
        ],
        tcti,
        require_hardware,
    )?;
    let tpmt = read_bounded(&tpmt_path, MAX_TOOL_FILE_BYTES)?;
    let tpm_public = parse_tpm_public(&tpmt).ok_or(Error::OperationFailed)?;
    if tpm_public != public {
        return Err(Error::OperationFailed);
    }
    Ok(PublicInfo {
        public,
        attributes_valid: true,
    })
}

fn validate_public_info(info: &PublicInfo) -> Result<(), Error> {
    if info.attributes_valid {
        Ok(())
    } else {
        Err(Error::OperationFailed)
    }
}

fn public_info_matches(info: &PublicInfo, expected: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    info.attributes_valid && info.public == *expected
}

fn temporary_directory() -> Result<TempDir, Error> {
    let directory = Builder::new()
        .prefix("agent-uplink-tpm-")
        .tempdir_in(TEMP_ROOT)
        .map_err(|_| Error::OperationFailed)?;
    #[cfg(unix)]
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::OperationFailed)?;
    Ok(directory)
}

fn run_tool_with_tcti(
    tool: Tool,
    arguments: &[std::ffi::OsString],
    tcti: &'static str,
    require_hardware: bool,
) -> Result<(), Error> {
    ensure_runtime(tool, require_hardware)?;
    let mut command = Command::new(tool.path());
    command
        .arg("-Q")
        .arg("-T")
        .arg(tcti)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir("/")
        // Production callers pass only HARDWARE_TCTI; the ignored simulator
        // test passes its compile-time SWTPM_TCTI. Remove environment
        // overrides so a caller cannot redirect either path at runtime.
        .env_remove("TPM2TOOLS_TCTI")
        .env_remove("TSS2_TCTI")
        .env_remove("TSS2_FAPI_CONFIG");

    let mut child = command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::Unavailable
        } else {
            Error::OperationFailed
        }
    })?;
    let deadline = Instant::now() + TOOL_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                if !require_hardware && !matches!(tool, Tool::FlushContext) {
                    // The direct swtpm TCTI has no resource manager.  Release
                    // every transient object after each tool invocation so a
                    // later process can reload the saved context without
                    // exhausting the simulator's small object-context pool.
                    run_tool_with_tcti(Tool::FlushContext, &[arg("-t")], tcti, require_hardware)?;
                }
                return Ok(());
            }
            Ok(Some(_)) => return Err(Error::OperationFailed),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::OperationFailed);
            }
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::OperationFailed);
            }
        }
    }
}

fn ensure_runtime(tool: Tool, require_hardware: bool) -> Result<(), Error> {
    if require_hardware {
        match fs::symlink_metadata(TPM_DEVICE) {
            Ok(metadata) if is_tpm_character_device(&metadata) => {}
            Ok(_) => return Err(Error::OperationFailed),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Unavailable);
            }
            Err(_) => return Err(Error::OperationFailed),
        }
    }
    match fs::metadata(tool.path()) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(Error::OperationFailed),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::Unavailable),
        Err(_) => Err(Error::OperationFailed),
    }
}

#[cfg(unix)]
fn is_tpm_character_device(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;

    metadata.file_type().is_char_device()
}

#[cfg(not(unix))]
fn is_tpm_character_device(_: &fs::Metadata) -> bool {
    false
}

fn arg(value: &str) -> std::ffi::OsString {
    std::ffi::OsString::from(value)
}

fn path_arg(path: &Path) -> std::ffi::OsString {
    path.as_os_str().to_os_string()
}

fn write_bounded(path: &Path, bytes: &[u8], limit: usize) -> Result<(), Error> {
    if bytes.len() > limit {
        return Err(Error::OperationFailed);
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).map_err(|_| Error::OperationFailed)?;
    file.write_all(bytes).map_err(|_| Error::OperationFailed)?;
    file.sync_all().map_err(|_| Error::OperationFailed)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let metadata = fs::metadata(path).map_err(|_| Error::OperationFailed)?;
    if metadata.len() > limit as u64 {
        return Err(Error::OperationFailed);
    }
    let mut file = File::open(path).map_err(|_| Error::OperationFailed)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .map_err(|_| Error::OperationFailed)?;
    if bytes.len() > limit {
        return Err(Error::OperationFailed);
    }
    Ok(bytes)
}

fn wipe_file(path: &Path) {
    let Ok(metadata) = fs::metadata(path) else {
        return;
    };
    let Ok(mut file) = OpenOptions::new().write(true).open(path) else {
        return;
    };
    let zeros = [0_u8; 4096];
    let mut remaining = metadata.len();
    while remaining != 0 {
        let count = remaining.min(zeros.len() as u64) as usize;
        if file.write_all(&zeros[..count]).is_err() {
            break;
        }
        remaining -= count as u64;
    }
    let _ = file.sync_all();
    let _ = fs::remove_file(path);
}

struct Reference {
    child_public: Vec<u8>,
    child_private: Zeroizing<Vec<u8>>,
    public: [u8; PUBLIC_KEY_BYTES],
}

fn encode_reference(
    child_public: &[u8],
    child_private: &[u8],
    public: &[u8; PUBLIC_KEY_BYTES],
) -> Result<Vec<u8>, Error> {
    if child_public.is_empty()
        || child_public.len() > MAX_BLOB_BYTES
        || child_private.is_empty()
        || child_private.len() > MAX_BLOB_BYTES
        || public[0] != 0x04
    {
        return Err(Error::OperationFailed);
    }
    let total = REFERENCE_MAGIC
        .len()
        .saturating_add(1)
        .saturating_add(2)
        .saturating_add(2)
        .saturating_add(child_public.len())
        .saturating_add(child_private.len())
        .saturating_add(PUBLIC_KEY_BYTES);
    if total > MAX_REFERENCE_BYTES
        || child_public.len() > u16::MAX as usize
        || child_private.len() > u16::MAX as usize
    {
        return Err(Error::OperationFailed);
    }
    let mut reference = Vec::with_capacity(total);
    reference.extend_from_slice(REFERENCE_MAGIC);
    reference.push(REFERENCE_VERSION);
    reference.extend_from_slice(&(child_public.len() as u16).to_be_bytes());
    reference.extend_from_slice(&(child_private.len() as u16).to_be_bytes());
    reference.extend_from_slice(child_public);
    reference.extend_from_slice(child_private);
    reference.extend_from_slice(public);
    Ok(reference)
}

fn parse_reference(reference: &[u8]) -> Result<Reference, Error> {
    if reference.len() > MAX_REFERENCE_BYTES || !reference.starts_with(REFERENCE_MAGIC) {
        return Err(Error::InvalidReference);
    }
    let mut cursor = REFERENCE_MAGIC.len();
    if reference.len() < cursor + 1 + 2 + 2 + PUBLIC_KEY_BYTES {
        return Err(Error::InvalidReference);
    }
    if reference[cursor] != REFERENCE_VERSION {
        return Err(Error::InvalidReference);
    }
    cursor += 1;
    let child_public_len = u16::from_be_bytes([reference[cursor], reference[cursor + 1]]) as usize;
    cursor += 2;
    let child_private_len = u16::from_be_bytes([reference[cursor], reference[cursor + 1]]) as usize;
    cursor += 2;
    if child_public_len == 0
        || child_public_len > MAX_BLOB_BYTES
        || child_private_len == 0
        || child_private_len > MAX_BLOB_BYTES
        || cursor
            .saturating_add(child_public_len)
            .saturating_add(child_private_len)
            .saturating_add(PUBLIC_KEY_BYTES)
            != reference.len()
    {
        return Err(Error::InvalidReference);
    }
    let child_public = reference[cursor..cursor + child_public_len].to_vec();
    cursor += child_public_len;
    let child_private = Zeroizing::new(reference[cursor..cursor + child_private_len].to_vec());
    cursor += child_private_len;
    let mut public = [0_u8; PUBLIC_KEY_BYTES];
    public.copy_from_slice(&reference[cursor..]);
    if child_public.is_empty() || public[0] != 0x04 {
        return Err(Error::InvalidReference);
    }
    Ok(Reference {
        child_public,
        child_private,
        public,
    })
}

fn validate_ecdsa_der(bytes: &[u8]) -> Result<(), Error> {
    let mut outer = DerCursor::new(bytes);
    let sequence = outer.tlv(0x30).ok_or(Error::OperationFailed)?;
    if !outer.is_empty() {
        return Err(Error::OperationFailed);
    }
    let mut body = DerCursor::new(sequence);
    let r = body.tlv(0x02).ok_or(Error::OperationFailed)?;
    let s = body.tlv(0x02).ok_or(Error::OperationFailed)?;
    if !body.is_empty() || !valid_der_integer(r) || !valid_der_integer(s) {
        return Err(Error::OperationFailed);
    }
    Ok(())
}

fn valid_der_integer(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 33 {
        return false;
    }
    if bytes.len() == 33 {
        bytes[0] == 0 && bytes[1] & 0x80 != 0
    } else if bytes[0] == 0 {
        bytes.len() > 1 && bytes[1] & 0x80 != 0
    } else {
        bytes[0] & 0x80 == 0
    }
}

fn parse_public_der(bytes: &[u8]) -> Option<[u8; PUBLIC_KEY_BYTES]> {
    if bytes.len() == PUBLIC_KEY_BYTES && bytes[0] == 0x04 {
        let mut public = [0_u8; PUBLIC_KEY_BYTES];
        public.copy_from_slice(bytes);
        return Some(public);
    }
    let mut outer = DerCursor::new(bytes);
    let sequence = outer.tlv(0x30)?;
    if !outer.is_empty() {
        return None;
    }
    let mut body = DerCursor::new(sequence);
    let algorithm = body.tlv(0x30)?;
    let bit_string = body.tlv(0x03)?;
    if !body.is_empty() {
        return None;
    }
    let mut algorithm = DerCursor::new(algorithm);
    if algorithm.tlv(0x06)? != b"\x2a\x86\x48\xce\x3d\x02\x01"
        || algorithm.tlv(0x06)? != b"\x2a\x86\x48\xce\x3d\x03\x01\x07"
        || !algorithm.is_empty()
    {
        return None;
    }
    if bit_string.len() != PUBLIC_KEY_BYTES + 1 || bit_string[0] != 0 || bit_string[1] != 0x04 {
        return None;
    }
    let mut public = [0_u8; PUBLIC_KEY_BYTES];
    public.copy_from_slice(&bit_string[1..]);
    Some(public)
}

/// Parse just enough TPMT_PUBLIC to enforce the key template we create and
/// return its uncompressed P-256 point.
fn parse_tpm_public(bytes: &[u8]) -> Option<[u8; PUBLIC_KEY_BYTES]> {
    let mut cursor = BinaryCursor::new(bytes);
    let kind = cursor.u16()?;
    let name_algorithm = cursor.u16()?;
    let attributes = cursor.u32()?;
    if kind != TPM_ALG_ECC
        || name_algorithm != TPM_ALG_SHA256
        || attributes != EXPECTED_OBJECT_ATTRIBUTES
    {
        return None;
    }
    let auth_policy = cursor.tpm2b()?;
    if !auth_policy.is_empty() {
        return None;
    }

    let symmetric = cursor.u16()?;
    if symmetric != TPM_ALG_NULL {
        return None;
    }
    let scheme = cursor.u16()?;
    if scheme != TPM_ALG_ECDSA || cursor.u16() != Some(TPM_ALG_SHA256) {
        return None;
    }
    if cursor.u16() != Some(TPM_ECC_NIST_P256) {
        return None;
    }
    let kdf = cursor.u16()?;
    if kdf != TPM_ALG_NULL {
        return None;
    }
    let x = cursor.tpm2b()?;
    let y = cursor.tpm2b()?;
    if x.len() != 32
        || y.len() != 32
        || !cursor.is_empty()
        || x.iter().all(|byte| *byte == 0)
        || y.iter().all(|byte| *byte == 0)
    {
        return None;
    }
    let mut public = [0_u8; PUBLIC_KEY_BYTES];
    public[0] = 0x04;
    public[1..33].copy_from_slice(x);
    public[33..].copy_from_slice(y);
    Some(public)
}

struct BinaryCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> BinaryCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(length)?;
        let value = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(value)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn tpm2b(&mut self) -> Option<&'a [u8]> {
        let length = self.u16()? as usize;
        self.take(length)
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

struct DerCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> DerCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn tlv(&mut self, expected_tag: u8) -> Option<&'a [u8]> {
        let tag = *self.bytes.get(self.offset)?;
        self.offset += 1;
        if tag != expected_tag {
            return None;
        }
        let first_length = *self.bytes.get(self.offset)?;
        self.offset += 1;
        let length = if first_length & 0x80 == 0 {
            first_length as usize
        } else {
            let octets = (first_length & 0x7f) as usize;
            if octets == 0 || octets > 2 {
                return None;
            }
            let bytes = self.bytes.get(self.offset..self.offset + octets)?;
            self.offset += octets;
            if bytes[0] == 0 || (octets == 1 && bytes[0] < 0x80) {
                return None;
            }
            let length = bytes
                .iter()
                .fold(0_usize, |value, byte| (value << 8) | *byte as usize);
            if length < 0x80 {
                return None;
            }
            length
        };
        self.take(length)
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(length)?;
        let value = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(value)
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_round_trip_is_bounded_and_opaque() {
        let child_public = vec![0x00, 0x01, 0x00, 0x0a];
        let child_private = vec![0xaa, 0xbb, 0xcc, 0xdd];
        let mut public = [0_u8; PUBLIC_KEY_BYTES];
        public[0] = 0x04;
        public[1] = 1;
        let encoded = encode_reference(&child_public, &child_private, &public).expect("reference");
        let parsed = parse_reference(&encoded).expect("parse");
        assert_eq!(parsed.child_public, child_public);
        assert_eq!(parsed.child_private.as_slice(), child_private.as_slice());
        assert_eq!(parsed.public, public);
        assert!(parse_reference(&encoded[..encoded.len() - 1]).is_err());
    }

    #[test]
    fn malformed_references_fail_closed() {
        assert_eq!(parse_reference(&[]).err(), Some(Error::InvalidReference));
        let mut reference = REFERENCE_MAGIC.to_vec();
        reference.extend_from_slice(&[REFERENCE_VERSION, 0, 0]);
        assert_eq!(
            parse_reference(&reference).err(),
            Some(Error::InvalidReference)
        );
        assert_eq!(
            parse_reference(&[0_u8; MAX_REFERENCE_BYTES + 1]).err(),
            Some(Error::InvalidReference)
        );
    }

    #[test]
    fn ecdsa_plain_signature_requires_strict_der() {
        let der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01];
        assert!(validate_ecdsa_der(&der).is_ok());
        assert!(validate_ecdsa_der(&[0_u8; 64]).is_err());

        let noncanonical = [0x30, 0x08, 0x02, 0x03, 0x00, 0x00, 0x80, 0x02, 0x01, 0x01];
        assert!(validate_ecdsa_der(&noncanonical).is_err());
    }

    #[test]
    fn public_spki_parser_extracts_uncompressed_sec1() {
        let algorithm = vec![
            0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ];
        let mut body = vec![0x30, 0x59];
        body.extend_from_slice(&algorithm);
        body.extend_from_slice(&[0x03, 0x42, 0x00, 0x04]);
        body.extend_from_slice(&[0x11; 64]);
        let public = parse_public_der(&body).expect("SPKI");
        assert_eq!(public[0], 0x04);
        assert_eq!(&public[1..], &[0x11; 64]);
    }

    #[test]
    fn tpm_public_parser_requires_fixed_nonduplicable_ecdsa_p256() {
        let mut public = Vec::new();
        public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        public.extend_from_slice(
            &(TPMA_OBJECT_FIXED_TPM
                | TPMA_OBJECT_FIXED_PARENT
                | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
                | TPMA_OBJECT_USER_WITH_AUTH
                | TPMA_OBJECT_SIGN_ENCRYPT)
                .to_be_bytes(),
        );
        public.extend_from_slice(&0_u16.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        public.extend_from_slice(&32_u16.to_be_bytes());
        public.extend_from_slice(&[1; 32]);
        public.extend_from_slice(&32_u16.to_be_bytes());
        public.extend_from_slice(&[2; 32]);
        assert!(parse_tpm_public(&public).is_some());
        let mut attributes = [0_u8; 4];
        attributes.copy_from_slice(&public[4..8]);
        let attributes = u32::from_be_bytes(attributes) | (1 << 16);
        public[4..8].copy_from_slice(&attributes.to_be_bytes());
        assert!(parse_tpm_public(&public).is_none());
    }

    #[test]
    #[ignore = "requires a disposable swtpm simulator on 127.0.0.1:2321"]
    fn swtpm_blob_round_trip_signs_after_reopen() {
        let (key, reference) = Key::create_with_tcti(SWTPM_TCTI, false).expect("create");
        let (_, second_reference) =
            Key::create_with_tcti(SWTPM_TCTI, false).expect("second create");
        assert_ne!(reference, second_reference);
        let expected_public = key.public_key_with_tcti(SWTPM_TCTI, false).expect("public");
        let reopened = Key::open_with_tcti(&reference, SWTPM_TCTI, false).expect("reopen");
        assert_eq!(
            reopened.public_key_with_tcti(SWTPM_TCTI, false),
            Ok(expected_public.clone())
        );
        let signature = reopened
            .sign_with_tcti(b"swtpm test", SWTPM_TCTI, false)
            .expect("signature");
        assert_eq!(signature.first(), Some(&0x30));
        assert!((8..=72).contains(&signature.len()));
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
            expected_public.as_slice(),
        )
        .verify(b"swtpm test", &signature)
        .expect("ring verification");
    }
}
