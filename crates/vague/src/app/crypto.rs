// 配置与来源路径的 AES-256-GCM 加解密与本机主密钥管理。

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, array::Array},
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand::RngExt;
use serde_json::Value;
use vague_platform::secret::{load_key, load_or_create_key};

use crate::consts::{APP_CONFIG_PATH, CONFIGS_DIR, MASTER_KEY_PATH};

const ENCRYPTED_PREFIX: &str = "enc:v1:";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

static KEY_CACHE: OnceLock<Mutex<HashMap<PathBuf, [u8; KEY_LEN]>>> = OnceLock::new();

#[cfg(test)]
std::thread_local! {
    static TEST_KEY_OVERRIDE: std::cell::RefCell<Option<[u8; KEY_LEN]>> = const { std::cell::RefCell::new(None) };
}

fn key_cache() -> &'static Mutex<HashMap<PathBuf, [u8; KEY_LEN]>> {
    KEY_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_key_for(root: &Path) -> PathBuf {
    fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
}

fn generate_random_key() -> [u8; KEY_LEN] {
    let mut key = [0_u8; KEY_LEN];
    rand::rng().fill(&mut key);
    key
}

fn missing_key_error(key_file: &Path) -> String {
    format!(
        "主密钥文件缺失（{}），无法解密已有加密配置，已阻止加载与写入。请恢复原主密钥文件后重启应用。",
        key_file.display()
    )
}

fn cache_key(cache: &mut HashMap<PathBuf, [u8; KEY_LEN]>, root: &Path, key: [u8; KEY_LEN]) {
    cache.insert(cache_key_for(root), key);
}

fn cached_key_if_present(
    cache: &mut HashMap<PathBuf, [u8; KEY_LEN]>,
    root: &Path,
    key_file: &Path,
) -> Option<[u8; KEY_LEN]> {
    let lookup_key = cache_key_for(root);
    let key = cache.get(&lookup_key).copied()?;
    if key_file.exists() {
        Some(key)
    } else {
        // 磁盘密钥文件已被移走或删除时必须失效内存缓存，防止后续继续使用旧缓存掩盖密钥缺失。
        cache.remove(&lookup_key);
        cache.remove(&root.to_path_buf());
        None
    }
}

fn decode_key_bytes(raw_key: Vec<u8>) -> Result<[u8; KEY_LEN], String> {
    raw_key.try_into().map_err(|_| "主密钥长度无效".to_string())
}

fn file_starts_with_encrypted_prefix(path: &Path) -> Result<bool, String> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("读取配置文件头失败 {}：{err}", path.display())),
    };
    let mut prefix = Vec::with_capacity(ENCRYPTED_PREFIX.len());
    file.take(ENCRYPTED_PREFIX.len() as u64)
        .read_to_end(&mut prefix)
        .map_err(|err| format!("读取配置文件头失败 {}：{err}", path.display()))?;
    Ok(prefix == ENCRYPTED_PREFIX.as_bytes())
}

fn dir_has_encrypted_files(dir: &Path) -> Result<bool, String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("读取配置目录失败 {}：{err}", dir.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|err| format!("遍历配置目录失败 {}：{err}", dir.display()))?;
        let file_type = entry
            .file_type()
            .map_err(|err| format!("读取文件类型失败 {}：{err}", entry.path().display()))?;
        if file_type.is_file() && file_starts_with_encrypted_prefix(&entry.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_safe_relative_path(relative: &str) -> bool {
    let path = Path::new(relative);
    !path.is_absolute()
        && !path.components().any(|component| {
            matches!(
                component,
                Component::CurDir
                    | Component::ParentDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        })
}

fn app_yaml_has_ciphertext(root: &Path) -> Result<bool, String> {
    let path = root.join(APP_CONFIG_PATH);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("读取 app.yaml 失败：{err}")),
    };
    let Ok(raw) = serde_saphyr::from_str::<Value>(&text) else {
        return Ok(text.contains(ENCRYPTED_PREFIX));
    };
    for key in ["configs", "overrides"] {
        let Some(items) = raw.get(key).and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            let encrypted = ["source_uri", "source-uri"]
                .iter()
                .filter_map(|key| item.get(*key).and_then(Value::as_str))
                .any(is_encrypted);
            if encrypted {
                return Ok(true);
            }
            if let Some(rel) = item.get("path").and_then(Value::as_str)
                && is_safe_relative_path(rel)
                && file_starts_with_encrypted_prefix(&root.join(rel))?
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn has_ciphertext(root: &Path) -> Result<bool, String> {
    if app_yaml_has_ciphertext(root)? {
        return Ok(true);
    }
    if dir_has_encrypted_files(&root.join(CONFIGS_DIR))? {
        return Ok(true);
    }
    dir_has_encrypted_files(&root.join("data/overrides"))
}

fn load_master_key(root: &Path) -> Result<[u8; KEY_LEN], String> {
    #[cfg(test)]
    if let Some(key) = TEST_KEY_OVERRIDE.with(|slot| *slot.borrow()) {
        return Ok(key);
    }

    let key_file = root.join(MASTER_KEY_PATH);
    let mut cache = key_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(key) = cached_key_if_present(&mut cache, root, &key_file) {
        return Ok(key);
    }

    let raw_key = match load_key(&key_file, KEY_LEN) {
        Ok(raw_key) => raw_key,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(missing_key_error(&key_file));
        }
        Err(error) => return Err(format!("加载本机主密钥失败：{error}")),
    };
    let key = decode_key_bytes(raw_key)?;
    cache_key(&mut cache, root, key);
    Ok(key)
}

fn load_or_init_master_key(root: &Path) -> Result<[u8; KEY_LEN], String> {
    #[cfg(test)]
    if let Some(key) = TEST_KEY_OVERRIDE.with(|slot| *slot.borrow()) {
        return Ok(key);
    }

    let key_file = root.join(MASTER_KEY_PATH);
    let mut cache = key_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(key) = cached_key_if_present(&mut cache, root, &key_file) {
        return Ok(key);
    }

    let raw_key = match load_key(&key_file, KEY_LEN) {
        Ok(raw_key) => raw_key,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if has_ciphertext(root)? {
                return Err(missing_key_error(&key_file));
            }
            load_or_create_key(&key_file, KEY_LEN, || generate_random_key().to_vec())
                .map_err(|error| format!("加载或创建本机主密钥失败：{error}"))?
        }
        Err(error) => return Err(format!("加载本机主密钥失败：{error}")),
    };

    let key = decode_key_bytes(raw_key)?;
    cache_key(&mut cache, root, key);
    Ok(key)
}

/// 若存在已有密文但主密钥缺失或无效，则阻止后续加载与写入。
pub(crate) fn check_master_key(root: &Path) -> Result<(), String> {
    #[cfg(test)]
    if TEST_KEY_OVERRIDE.with(|slot| slot.borrow().is_some()) {
        return Ok(());
    }

    if has_ciphertext(root)? {
        load_master_key(root)?;
    }
    Ok(())
}

/// 判断文本是否带有已加密前缀。
pub(crate) fn is_encrypted(text: &str) -> bool {
    text.starts_with(ENCRYPTED_PREFIX)
}

/// 使用指定 32 字节密钥加密明文，每次生成独立随机 nonce。
pub(crate) fn encrypt_with_key(key: &[u8; KEY_LEN], plaintext: &str) -> Result<String, String> {
    let mut nonce = [0_u8; NONCE_LEN];
    rand::rng().fill(&mut nonce);

    let cipher = Aes256Gcm::new(&Array(*key));
    let ciphertext = cipher
        .encrypt(&Array(nonce), plaintext.as_bytes())
        .map_err(|_| "AES-256-GCM 加密失败".to_string())?;

    let mut payload = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&ciphertext);
    Ok(format!(
        "{ENCRYPTED_PREFIX}{}",
        BASE64_STANDARD.encode(payload)
    ))
}

/// 使用指定 32 字节密钥解密密文。
pub(crate) fn decrypt_with_key(key: &[u8; KEY_LEN], ciphertext: &str) -> Result<String, String> {
    let encoded = ciphertext
        .strip_prefix(ENCRYPTED_PREFIX)
        .ok_or_else(|| "密文格式无效：缺少加密前缀".to_string())?;
    let payload = BASE64_STANDARD
        .decode(encoded.trim())
        .map_err(|error| format!("密文 Base64 解码失败：{error}"))?;
    if payload.len() < NONCE_LEN + 16 {
        return Err("密文长度无效".to_string());
    }

    let (nonce_bytes, body) = payload.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| "密文 nonce 长度无效".to_string())?;

    let cipher = Aes256Gcm::new(&Array(*key));
    let plaintext = cipher
        .decrypt(&Array(nonce), body)
        .map_err(|_| "AES-256-GCM 解密或校验失败".to_string())?;
    String::from_utf8(plaintext).map_err(|error| format!("解密结果不是有效 UTF-8：{error}"))
}

/// 使用本机主密钥加密明文。
pub(crate) fn encrypt(root: &Path, plaintext: &str) -> Result<String, String> {
    let key = load_or_init_master_key(root)?;
    encrypt_with_key(&key, plaintext)
}

/// 使用本机主密钥解密密文；主密钥缺失时直接报错，不创建新密钥。
pub(crate) fn decrypt(root: &Path, ciphertext: &str) -> Result<String, String> {
    let key = load_master_key(root)?;
    decrypt_with_key(&key, ciphertext)
}

/// 若内容已加密则解密，否则原样返回明文。
pub(crate) fn decrypt_if_needed(root: &Path, content: &str) -> Result<String, String> {
    if is_encrypted(content) {
        decrypt(root, content)
    } else {
        Ok(content.to_string())
    }
}

/// 在当前测试线程注入临时主密钥，避免测试依赖系统密钥环或硬编码密钥。
#[cfg(test)]
pub(crate) fn with_test_key<T>(key: [u8; KEY_LEN], f: impl FnOnce() -> T) -> T {
    struct ResetGuard(Option<[u8; KEY_LEN]>);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            TEST_KEY_OVERRIDE.with(|slot| *slot.borrow_mut() = self.0);
        }
    }

    let previous = TEST_KEY_OVERRIDE.with(|slot| slot.borrow_mut().replace(key));
    let _guard = ResetGuard(previous);
    f()
}

#[cfg(test)]
#[path = "crypto_test.rs"]
mod tests;
