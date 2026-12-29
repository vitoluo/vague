// 迁移阶段 AES-256-GCM 加解密、旧布局密文扫描与本机主密钥按需创建。

use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, array::Array},
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand::RngExt;
use serde_json::Value;
use vague_platform::secret::{load_key, load_or_create_key};

use crate::{APP_CONFIG_PATH, CONFIGS_DIR, LEGACY_OVERRIDES_DIR, MASTER_KEY_PATH};

const ENCRYPTED_PREFIX: &str = "enc:v1:";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

fn generate_random_key() -> [u8; KEY_LEN] {
    let mut key = [0_u8; KEY_LEN];
    rand::rng().fill(&mut key);
    key
}

fn missing_key_error(key_file: &Path) -> String {
    format!(
        "主密钥文件缺失（{}），无法解密已有加密配置，已阻止迁移。请恢复原主密钥文件后重试。",
        key_file.display()
    )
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

pub(crate) fn is_safe_relative_path(relative: &str) -> bool {
    if relative.is_empty() {
        return false;
    }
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
                .filter_map(|field| item.get(*field).and_then(Value::as_str))
                .any(is_encrypted);
            if encrypted {
                return Ok(true);
            }
            if let Some(rel) = item.get("path").and_then(Value::as_str) {
                let normalized = rel.replace('\\', "/");
                if is_safe_relative_path(&normalized)
                    && file_starts_with_encrypted_prefix(&root.join(&normalized))?
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub(crate) fn has_ciphertext(root: &Path) -> Result<bool, String> {
    if app_yaml_has_ciphertext(root)? {
        return Ok(true);
    }
    if dir_has_encrypted_files(&root.join(CONFIGS_DIR))? {
        return Ok(true);
    }
    dir_has_encrypted_files(&root.join(LEGACY_OVERRIDES_DIR))
}

fn load_master_key(root: &Path, allow_create: bool) -> Result<[u8; KEY_LEN], String> {
    let key_file = root.join(MASTER_KEY_PATH);
    match load_key(&key_file, KEY_LEN) {
        Ok(raw_key) => return decode_key_bytes(raw_key),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("加载本机主密钥失败：{error}")),
    }
    if !allow_create || has_ciphertext(root)? {
        return Err(missing_key_error(&key_file));
    }
    let raw_key = load_or_create_key(&key_file, KEY_LEN, || generate_random_key().to_vec())
        .map_err(|error| format!("加载或创建本机主密钥失败：{error}"))?;
    decode_key_bytes(raw_key)
}

/// 校验主密钥状态：已存在则校验长度；缺失时扫描密文，有密文阻断、无密文放行且不创建新密钥。
pub(crate) fn check_master_key(root: &Path) -> Result<(), String> {
    let key_file = root.join(MASTER_KEY_PATH);
    match load_key(&key_file, KEY_LEN) {
        Ok(raw_key) => {
            decode_key_bytes(raw_key)?;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if has_ciphertext(root)? {
                return Err(missing_key_error(&key_file));
            }
            Ok(())
        }
        Err(error) => Err(format!("加载本机主密钥失败：{error}")),
    }
}

pub(crate) fn is_encrypted(text: &str) -> bool {
    text.starts_with(ENCRYPTED_PREFIX)
}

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

pub(crate) fn decrypt_with_key(key: &[u8; KEY_LEN], ciphertext: &str) -> Result<String, String> {
    let encoded = ciphertext
        .strip_prefix(ENCRYPTED_PREFIX)
        .ok_or_else(|| "密文格式无效：缺少加密前缀".to_string())?;
    let payload = BASE64_STANDARD
        .decode(encoded.trim())
        .map_err(|error| format!("密文 Base64 解码失败：{error}"))?;
    let Some((nonce, body)) = payload.split_first_chunk::<NONCE_LEN>() else {
        return Err("密文长度无效".to_string());
    };
    if body.len() < 16 {
        return Err("密文长度无效".to_string());
    }

    let cipher = Aes256Gcm::new(&Array(*key));
    let plaintext = cipher
        .decrypt(&Array(*nonce), body)
        .map_err(|_| "AES-256-GCM 解密或校验失败".to_string())?;
    String::from_utf8(plaintext).map_err(|error| format!("解密结果不是有效 UTF-8：{error}"))
}

pub(crate) fn encrypt(root: &Path, plaintext: &str) -> Result<String, String> {
    let key = load_master_key(root, true)?;
    encrypt_with_key(&key, plaintext)
}

pub(crate) fn decrypt(root: &Path, ciphertext: &str) -> Result<String, String> {
    let key = load_master_key(root, false)?;
    decrypt_with_key(&key, ciphertext)
}

pub(crate) fn decrypt_if_needed(root: &Path, content: &str) -> Result<String, String> {
    if is_encrypted(content) {
        decrypt(root, content)
    } else {
        Ok(content.to_string())
    }
}

fn is_temp_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with('.') && name.ends_with(".tmp"))
}

/// 扫描 `data/configs/` 并将未加密的非临时文件按路径字典序原地原子加密；已加密文件保留原 nonce 跳过。
///
/// 在首次原地加密前调用 `before_first_write`（供 `v1_to_v2` 写入断点版本标记并置位保护主密钥）。
pub(crate) fn encrypt_plaintext_configs_dir(
    root: &Path,
    skip_paths: &[PathBuf],
    mut before_first_write: impl FnMut() -> Result<(), String>,
) -> Result<bool, String> {
    let dir = root.join(CONFIGS_DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("读取配置目录失败 {}：{error}", dir.display())),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|error| format!("遍历配置目录失败 {}：{error}", dir.display()))?;
        let file_type = entry
            .file_type()
            .map_err(|error| format!("读取文件类型失败 {}：{error}", entry.path().display()))?;
        if file_type.is_file() {
            paths.push(entry.path());
        }
    }
    paths.sort();

    let mut wrote_any = false;
    for path in paths {
        if is_temp_file(&path) || skip_paths.iter().any(|skip| skip == &path) {
            continue;
        }
        let content = fs::read_to_string(&path)
            .map_err(|error| format!("读取配置文件失败 {}：{error}", path.display()))?;
        if is_encrypted(&content) {
            continue;
        }
        if !wrote_any {
            before_first_write()?;
            wrote_any = true;
        }
        let encrypted = encrypt(root, &content)
            .map_err(|error| format!("加密明文配置文件失败 {}：{error}", path.display()))?;
        vague_common::fs::atomic_write_file(&path, encrypted.as_bytes(), None)
            .map_err(|error| format!("写回加密配置文件失败 {}：{error}", path.display()))?;
    }
    Ok(wrote_any)
}
