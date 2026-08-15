use super::*;

/// Byte sequence that only a core build with the Kiro provider contains: the path of the Kiro
/// token file it reads. Probing the binary keeps the check offline and works before any Kiro
/// credential exists, which a management API round trip cannot do.
const KIRO_CORE_MARKER: &[u8] = b"kiro-auth-token.json";
const SCAN_CHUNK_BYTES: usize = 1024 * 1024;

/// Whether the installed core can serve Kiro credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum KiroCoreSupport {
    /// The core carries the Kiro provider.
    Supported,
    /// The core was readable and has no Kiro provider, so imported credentials stay idle.
    Unsupported,
    /// The core is missing or unreadable, so no claim can be made.
    Unknown,
}

/// Probes the installed core binary for Kiro provider support.
pub(crate) fn detect_kiro_core_support() -> KiroCoreSupport {
    let Ok(install_dir) = core_install_dir() else {
        return KiroCoreSupport::Unknown;
    };
    let Some(binary) = find_core_binary(&install_dir) else {
        return KiroCoreSupport::Unknown;
    };
    match binary_contains_marker(&binary, KIRO_CORE_MARKER) {
        Ok(true) => KiroCoreSupport::Supported,
        Ok(false) => KiroCoreSupport::Unsupported,
        Err(_) => KiroCoreSupport::Unknown,
    }
}

/// Streams a file looking for `marker`, keeping enough of the previous chunk that a marker
/// straddling a chunk boundary is still found.
pub(crate) fn binary_contains_marker(path: &Path, marker: &[u8]) -> Result<bool, String> {
    if marker.is_empty() {
        return Ok(false);
    }
    let mut file = File::open(path)
        .map_err(|error| format!("读取内核程序失败 {}: {error}", path_to_string(path)))?;
    let overlap = marker.len() - 1;
    let mut chunk = vec![0u8; SCAN_CHUNK_BYTES];
    let mut window: Vec<u8> = Vec::with_capacity(SCAN_CHUNK_BYTES + overlap);
    loop {
        let read = file
            .read(&mut chunk)
            .map_err(|error| format!("读取内核程序失败 {}: {error}", path_to_string(path)))?;
        if read == 0 {
            return Ok(false);
        }
        window.extend_from_slice(&chunk[..read]);
        if contains_subslice(&window, marker) {
            return Ok(true);
        }
        let discard = window.len().saturating_sub(overlap);
        window.drain(..discard);
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    (0..=haystack.len() - needle.len())
        .any(|index| haystack[index] == first && &haystack[index..index + needle.len()] == needle)
}
