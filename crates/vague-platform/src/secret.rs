// 平台主密钥文件保护原语：Windows 使用 DPAPI 保护，Unix 使用 0o600 受限文件存储。

use std::fs;
use std::io;
use std::path::Path;

/// 仅加载已有平台主密钥；文件不存在时返回 NotFound 且不创建新密钥。
pub fn load_key(key_file: &Path, expected_len: usize) -> io::Result<Vec<u8>> {
    load_platform_key(key_file, expected_len)
}

/// 加载或创建平台主密钥，仅在密钥文件不存在时生成新密钥。
pub fn load_or_create_key(
    key_file: &Path,
    expected_len: usize,
    generate: impl FnOnce() -> Vec<u8>,
) -> io::Result<Vec<u8>> {
    match load_platform_key(key_file, expected_len) {
        Ok(key) => Ok(key),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let key = generate_checked(expected_len, generate)?;
            save_platform_key(key_file, &key)?;
            Ok(key)
        }
        Err(err) => Err(err),
    }
}

fn validate_key_len(key: &[u8], expected_len: usize) -> io::Result<()> {
    if key.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "主密钥长度无效：期望 {} 字节，实际 {} 字节",
                expected_len,
                key.len()
            ),
        ));
    }
    Ok(())
}

fn generate_checked(
    expected_len: usize,
    generate: impl FnOnce() -> Vec<u8>,
) -> io::Result<Vec<u8>> {
    let key = generate();
    validate_key_len(&key, expected_len)?;
    Ok(key)
}

fn ensure_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn write_key_file(key_file: &Path, key: &[u8]) -> io::Result<()> {
    use std::io::Write;

    ensure_parent_dir(key_file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(key_file)?;
        file.write_all(key)?;
        file.sync_all()?;
        fs::set_permissions(key_file, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(key_file)?;
        file.write_all(key)?;
        file.sync_all()?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod windows_dpapi {
    use std::ptr;

    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    struct LocalMemGuard(HLOCAL);

    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    pub(super) fn protect(plaintext: &[u8]) -> std::io::Result<Vec<u8>> {
        let len = u32::try_from(plaintext.len())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "主密钥过长"))?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _guard = LocalMemGuard(out_blob.pbData.cast());
        let slice =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        Ok(slice.to_vec())
    }

    pub(super) fn unprotect(ciphertext: &[u8]) -> std::io::Result<Vec<u8>> {
        let len = u32::try_from(ciphertext.len())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "密文长度无效"))?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: ciphertext.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _guard = LocalMemGuard(out_blob.pbData.cast());
        let slice =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        Ok(slice.to_vec())
    }
}

#[cfg(target_os = "windows")]
fn load_platform_key(key_file: &Path, expected_len: usize) -> io::Result<Vec<u8>> {
    let protected = fs::read(key_file)?;
    let key = windows_dpapi::unprotect(&protected)?;
    validate_key_len(&key, expected_len)?;
    Ok(key)
}

#[cfg(target_os = "windows")]
fn save_platform_key(key_file: &Path, key: &[u8]) -> io::Result<()> {
    let protected = windows_dpapi::protect(key)?;
    ensure_parent_dir(key_file)?;
    fs::write(key_file, protected)
}

#[cfg(not(target_os = "windows"))]
fn load_platform_key(key_file: &Path, expected_len: usize) -> io::Result<Vec<u8>> {
    let key = fs::read(key_file)?;
    validate_key_len(&key, expected_len)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_file, fs::Permissions::from_mode(0o600))?;
    }
    Ok(key)
}

#[cfg(not(target_os = "windows"))]
fn save_platform_key(key_file: &Path, key: &[u8]) -> io::Result<()> {
    write_key_file(key_file, key)
}

#[cfg(test)]
#[path = "secret_test.rs"]
mod tests;
