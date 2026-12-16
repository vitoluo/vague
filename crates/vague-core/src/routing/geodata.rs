use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use anyhow::{Result, anyhow, bail};
use ipnet::IpNet;

use super::matcher::{GeoIpMatcher, GeoSiteMatcher, IpRangeSetBuilder};

const WIRE_TYPE_VARINT: u8 = 0;
const WIRE_TYPE_FIXED64: u8 = 1;
const WIRE_TYPE_BYTES: u8 = 2;
const WIRE_TYPE_FIXED32: u8 = 5;

/// Geosite 条目属性过滤条件（`@attr` 或 `@!attr`）。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct GeoSiteAttrFilter {
    pub name: String,
    pub negated: bool,
}

/// Geosite 查询键，包含标准化小写分组代码与属性过滤条件。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct GeoSiteQuery {
    pub code: String,
    pub attrs: Vec<GeoSiteAttrFilter>,
}

impl GeoSiteQuery {
    /// 构建标准化后的 Geosite 查询键。
    pub fn new(code: impl Into<String>, attrs: Vec<GeoSiteAttrFilter>) -> Self {
        let code = code.into().trim().to_ascii_lowercase();
        let attrs = attrs
            .into_iter()
            .map(|attr| GeoSiteAttrFilter {
                name: attr.name.trim().to_ascii_lowercase(),
                negated: attr.negated,
            })
            .collect();
        Self { code, attrs }
    }
}

/// Geosite 域名规则类型，与 V2Ray protobuf 枚举对齐。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GeoSiteDomainKind {
    Plain,
    Regex,
    Domain,
    Full,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RawGeoSiteAttr {
    pub key: String,
    pub bool_value: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RawGeoSiteDomain {
    pub kind: GeoSiteDomainKind,
    pub value: String,
    pub attrs: Vec<RawGeoSiteAttr>,
}

#[derive(Clone, Debug)]
pub(crate) struct RawGeoIp {
    nets: Vec<IpNet>,
    inverse_match: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileFingerprint {
    len: u64,
    modified: Option<SystemTime>,
}

/// Geodata 按需加载与编译缓存仓库。
pub struct GeoDataStore {
    geosite_path: PathBuf,
    geoip_path: PathBuf,
    raw_geosites: HashMap<String, Vec<RawGeoSiteDomain>>,
    missing_geosite_codes: HashSet<String>,
    geosite_matchers: HashMap<GeoSiteQuery, Arc<GeoSiteMatcher>>,
    geosite_fingerprint: Option<FileFingerprint>,
    geosite_load_failed: bool,
    geosite_last_failed_fingerprint: Option<FileFingerprint>,
    geoip_matchers: HashMap<String, Arc<GeoIpMatcher>>,
    geoip_fingerprint: Option<FileFingerprint>,
    geoip_load_failed: bool,
    geoip_last_failed_fingerprint: Option<FileFingerprint>,
    empty_geosite: Arc<GeoSiteMatcher>,
    empty_geoip: Arc<GeoIpMatcher>,
}

impl GeoDataStore {
    /// 基于指定 `geosite.dat` 与 `geoip.dat` 路径创建空仓库。
    pub fn new(geosite_path: PathBuf, geoip_path: PathBuf) -> Self {
        Self {
            geosite_path,
            geoip_path,
            raw_geosites: HashMap::new(),
            missing_geosite_codes: HashSet::new(),
            geosite_matchers: HashMap::new(),
            geosite_fingerprint: None,
            geosite_load_failed: false,
            geosite_last_failed_fingerprint: None,
            geoip_matchers: HashMap::new(),
            geoip_fingerprint: None,
            geoip_load_failed: false,
            geoip_last_failed_fingerprint: None,
            empty_geosite: Arc::new(GeoSiteMatcher::empty()),
            empty_geoip: Arc::new(GeoIpMatcher::empty()),
        }
    }

    /// 使全部已缓存的 Geosite 与 GeoIP 数据失效，下次加载时重新从磁盘读取。
    pub fn invalidate(&mut self) {
        self.invalidate_geosite();
        self.invalidate_geoip();
    }

    /// 使 Geosite 缓存及匹配器失效。
    pub fn invalidate_geosite(&mut self) {
        self.raw_geosites.clear();
        self.missing_geosite_codes.clear();
        self.geosite_matchers.clear();
        self.geosite_fingerprint = None;
        self.geosite_load_failed = false;
        self.geosite_last_failed_fingerprint = None;
    }

    /// 使 GeoIP 缓存及匹配器失效。
    pub fn invalidate_geoip(&mut self) {
        self.geoip_matchers.clear();
        self.geoip_fingerprint = None;
        self.geoip_load_failed = false;
        self.geoip_last_failed_fingerprint = None;
    }

    /// 事务性保旧重载指定的 Geosite 查询列表；仅新文件解析成功时原子替换旧缓存并返回 `true`。
    pub fn reload_geosites(&mut self, queries: &[GeoSiteQuery]) -> bool {
        self.load_geosites_transactional(queries)
    }

    /// 事务性保旧重载指定的 GeoIP 分组列表；仅新文件解析成功时原子替换旧缓存并返回 `true`。
    pub fn reload_geoips(&mut self, codes: &[String]) -> bool {
        self.load_geoips_transactional(codes)
    }

    /// 增量按需加载并编译指定的 Geosite 查询列表；若因文件更新或从失败恢复而替换缓存则返回 `true`。
    pub fn ensure_geosites(&mut self, queries: &[GeoSiteQuery]) -> bool {
        if queries.is_empty() || self.geosite_path.as_os_str().is_empty() {
            return false;
        }
        let current_fp = read_file_fingerprint(&self.geosite_path);
        let has_valid_state = self.geosite_fingerprint.is_some()
            || !self.raw_geosites.is_empty()
            || !self.missing_geosite_codes.is_empty()
            || !self.geosite_matchers.is_empty();

        // 已存在有效缓存且文件指纹发生变化：事务性全量重载，解析失败时保留旧缓存。
        if has_valid_state && current_fp != self.geosite_fingerprint {
            if self.geosite_load_failed && current_fp == self.geosite_last_failed_fingerprint {
                return false;
            }
            return self.load_geosites_transactional(queries);
        }

        // 文件指纹回到既有有效版本：清除历史失败标记。
        if has_valid_state && current_fp == self.geosite_fingerprint {
            self.geosite_load_failed = false;
            self.geosite_last_failed_fingerprint = None;
        }

        // 尚未建立有效缓存且上次加载失败：相同指纹不重复读盘告警，新指纹触发恢复加载。
        if !has_valid_state && self.geosite_load_failed {
            if current_fp == self.geosite_last_failed_fingerprint {
                return false;
            }
            return self.load_geosites_transactional(queries);
        }

        let mut needed_codes = HashSet::new();
        for query in queries {
            if !query.code.is_empty()
                && !self.raw_geosites.contains_key(&query.code)
                && !self.missing_geosite_codes.contains(&query.code)
            {
                needed_codes.insert(query.code.clone());
            }
        }

        if !needed_codes.is_empty() {
            match load_geosite_entries(&self.geosite_path, &needed_codes) {
                Ok(LoadedEntries {
                    fingerprint,
                    entries,
                }) => {
                    self.geosite_fingerprint = fingerprint;
                    self.geosite_load_failed = false;
                    self.geosite_last_failed_fingerprint = None;
                    for code in needed_codes {
                        if let Some(domains) = entries.get(&code) {
                            self.raw_geosites.insert(code, domains.clone());
                        } else {
                            crate::log::warning(format_args!(
                                "geosite.dat 中未找到规则分组：{code}"
                            ));
                            self.missing_geosite_codes.insert(code);
                        }
                    }
                }
                Err(error) => {
                    crate::log::warning(format_args!(
                        "加载 geosite.dat 失败（{}）：{error}",
                        self.geosite_path.display()
                    ));
                    self.geosite_load_failed = true;
                    self.geosite_last_failed_fingerprint = current_fp;
                }
            }
        }

        for query in queries {
            if self.geosite_matchers.contains_key(query) {
                continue;
            }
            if let Some(domains) = self.raw_geosites.get(&query.code) {
                let filtered: Vec<&RawGeoSiteDomain> = domains
                    .iter()
                    .filter(|domain| matches_attr_filters(domain, &query.attrs))
                    .collect();
                self.geosite_matchers.insert(
                    query.clone(),
                    Arc::new(GeoSiteMatcher::from_domains(&filtered)),
                );
            } else if !self.geosite_load_failed {
                self.geosite_matchers
                    .insert(query.clone(), Arc::clone(&self.empty_geosite));
            }
        }

        false
    }

    fn load_geosites_transactional(&mut self, queries: &[GeoSiteQuery]) -> bool {
        if self.geosite_path.as_os_str().is_empty() {
            return false;
        }
        let mut all_codes = HashSet::new();
        for query in queries {
            if !query.code.is_empty() {
                all_codes.insert(query.code.clone());
            }
        }
        if all_codes.is_empty() {
            return false;
        }
        let current_fp = read_file_fingerprint(&self.geosite_path);
        match load_geosite_entries(&self.geosite_path, &all_codes) {
            Ok(LoadedEntries {
                fingerprint,
                entries,
            }) => {
                let mut next_raw = HashMap::with_capacity(entries.len());
                let mut next_missing = HashSet::new();
                for code in all_codes {
                    if let Some(domains) = entries.get(&code) {
                        next_raw.insert(code, domains.clone());
                    } else {
                        crate::log::warning(format_args!("geosite.dat 中未找到规则分组：{code}"));
                        next_missing.insert(code);
                    }
                }
                let mut next_matchers = HashMap::with_capacity(queries.len());
                for query in queries {
                    if next_matchers.contains_key(query) {
                        continue;
                    }
                    if let Some(domains) = next_raw.get(&query.code) {
                        let filtered: Vec<&RawGeoSiteDomain> = domains
                            .iter()
                            .filter(|domain| matches_attr_filters(domain, &query.attrs))
                            .collect();
                        next_matchers.insert(
                            query.clone(),
                            Arc::new(GeoSiteMatcher::from_domains(&filtered)),
                        );
                    } else {
                        next_matchers.insert(query.clone(), Arc::clone(&self.empty_geosite));
                    }
                }
                self.raw_geosites = next_raw;
                self.missing_geosite_codes = next_missing;
                self.geosite_matchers = next_matchers;
                self.geosite_fingerprint = fingerprint;
                self.geosite_load_failed = false;
                self.geosite_last_failed_fingerprint = None;
                true
            }
            Err(error) => {
                crate::log::warning(format_args!(
                    "加载 geosite.dat 失败（{}）：{error}",
                    self.geosite_path.display()
                ));
                self.geosite_load_failed = true;
                self.geosite_last_failed_fingerprint = current_fp;
                false
            }
        }
    }

    /// 增量按需加载并编译指定的 GeoIP 分组列表；若因文件更新或从失败恢复而替换缓存则返回 `true`。
    pub fn ensure_geoips(&mut self, codes: &[String]) -> bool {
        if codes.is_empty() || self.geoip_path.as_os_str().is_empty() {
            return false;
        }
        let current_fp = read_file_fingerprint(&self.geoip_path);
        let has_valid_state = self.geoip_fingerprint.is_some() || !self.geoip_matchers.is_empty();

        if has_valid_state && current_fp != self.geoip_fingerprint {
            if self.geoip_load_failed && current_fp == self.geoip_last_failed_fingerprint {
                return false;
            }
            return self.load_geoips_transactional(codes);
        }

        if has_valid_state && current_fp == self.geoip_fingerprint {
            self.geoip_load_failed = false;
            self.geoip_last_failed_fingerprint = None;
        }

        if !has_valid_state && self.geoip_load_failed {
            if current_fp == self.geoip_last_failed_fingerprint {
                return false;
            }
            return self.load_geoips_transactional(codes);
        }

        let mut needed_codes = HashSet::new();
        for code in codes {
            let normalized = code.trim().to_ascii_lowercase();
            if !normalized.is_empty() && !self.geoip_matchers.contains_key(&normalized) {
                needed_codes.insert(normalized);
            }
        }

        if needed_codes.is_empty() {
            return false;
        }

        match load_geoip_entries(&self.geoip_path, &needed_codes) {
            Ok(LoadedEntries {
                fingerprint,
                entries,
            }) => {
                self.geoip_fingerprint = fingerprint;
                self.geoip_load_failed = false;
                self.geoip_last_failed_fingerprint = None;
                for code in needed_codes {
                    if let Some(raw) = entries.get(&code) {
                        let matcher = compile_geoip_matcher(raw);
                        self.geoip_matchers.insert(code, Arc::new(matcher));
                    } else {
                        crate::log::warning(format_args!("geoip.dat 中未找到规则分组：{code}"));
                        self.geoip_matchers
                            .insert(code, Arc::clone(&self.empty_geoip));
                    }
                }
            }
            Err(error) => {
                crate::log::warning(format_args!(
                    "加载 geoip.dat 失败（{}）：{error}",
                    self.geoip_path.display()
                ));
                self.geoip_load_failed = true;
                self.geoip_last_failed_fingerprint = current_fp;
            }
        }

        false
    }

    fn load_geoips_transactional(&mut self, codes: &[String]) -> bool {
        if self.geoip_path.as_os_str().is_empty() {
            return false;
        }
        let mut all_codes = HashSet::new();
        for code in codes {
            let normalized = code.trim().to_ascii_lowercase();
            if !normalized.is_empty() {
                all_codes.insert(normalized);
            }
        }
        if all_codes.is_empty() {
            return false;
        }
        let current_fp = read_file_fingerprint(&self.geoip_path);
        match load_geoip_entries(&self.geoip_path, &all_codes) {
            Ok(LoadedEntries {
                fingerprint,
                entries,
            }) => {
                let mut next_matchers = HashMap::with_capacity(all_codes.len());
                for code in all_codes {
                    if let Some(raw) = entries.get(&code) {
                        let matcher = compile_geoip_matcher(raw);
                        next_matchers.insert(code, Arc::new(matcher));
                    } else {
                        crate::log::warning(format_args!("geoip.dat 中未找到规则分组：{code}"));
                        next_matchers.insert(code, Arc::clone(&self.empty_geoip));
                    }
                }
                self.geoip_matchers = next_matchers;
                self.geoip_fingerprint = fingerprint;
                self.geoip_load_failed = false;
                self.geoip_last_failed_fingerprint = None;
                true
            }
            Err(error) => {
                crate::log::warning(format_args!(
                    "加载 geoip.dat 失败（{}）：{error}",
                    self.geoip_path.display()
                ));
                self.geoip_load_failed = true;
                self.geoip_last_failed_fingerprint = current_fp;
                false
            }
        }
    }

    /// 获取已编译的 Geosite 匹配器；未加载或缺失时返回空匹配器。
    pub fn get_geosite(&self, query: &GeoSiteQuery) -> Arc<GeoSiteMatcher> {
        self.geosite_matchers
            .get(query)
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::clone(&self.empty_geosite))
    }

    /// 获取已编译的 GeoIP 匹配器；未加载或缺失时返回空匹配器。
    pub fn get_geoip(&self, code: &str) -> Arc<GeoIpMatcher> {
        let key = code.trim().to_ascii_lowercase();
        self.geoip_matchers
            .get(&key)
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::clone(&self.empty_geoip))
    }
}

fn compile_geoip_matcher(raw: &RawGeoIp) -> GeoIpMatcher {
    let mut builder = IpRangeSetBuilder::new();
    for net in &raw.nets {
        builder.insert_net(*net);
    }
    GeoIpMatcher::new(builder.finish(), raw.inverse_match, raw.nets.len())
}

fn matches_attr_filters(domain: &RawGeoSiteDomain, filters: &[GeoSiteAttrFilter]) -> bool {
    filters.iter().all(|filter| {
        let has_attr = domain
            .attrs
            .iter()
            .any(|attr| attr.key == filter.name && attr.bool_value != Some(false));
        if filter.negated { !has_attr } else { has_attr }
    })
}

fn read_file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    let metadata = fs::metadata(path).ok()?;
    Some(FileFingerprint {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

fn read_bytes_with_fingerprint(path: &Path) -> Result<(Option<FileFingerprint>, Vec<u8>)> {
    let mut file = fs::File::open(path)?;
    let fp = file.metadata().ok().map(|metadata| FileFingerprint {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    });
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((fp, bytes))
}

struct LoadedEntries<T> {
    fingerprint: Option<FileFingerprint>,
    entries: HashMap<String, T>,
}

fn load_geosite_entries(
    path: &Path,
    needed_codes: &HashSet<String>,
) -> Result<LoadedEntries<Vec<RawGeoSiteDomain>>> {
    let (fingerprint, bytes) = read_bytes_with_fingerprint(path)?;
    let entries = parse_geosite_list_bytes(&bytes, needed_codes)?;
    Ok(LoadedEntries {
        fingerprint,
        entries,
    })
}

fn load_geoip_entries(
    path: &Path,
    needed_codes: &HashSet<String>,
) -> Result<LoadedEntries<RawGeoIp>> {
    let (fingerprint, bytes) = read_bytes_with_fingerprint(path)?;
    let entries = parse_geoip_list_bytes(&bytes, needed_codes)?;
    Ok(LoadedEntries {
        fingerprint,
        entries,
    })
}

pub(crate) fn parse_geosite_list_bytes(
    bytes: &[u8],
    needed_codes: &HashSet<String>,
) -> Result<HashMap<String, Vec<RawGeoSiteDomain>>> {
    let mut result = HashMap::new();
    if needed_codes.is_empty() {
        return Ok(result);
    }

    let mut reader = WireReader::new(bytes);
    while let Some((field, wire_type)) = reader.read_tag()? {
        if field == 1 && wire_type == WIRE_TYPE_BYTES {
            let entry = reader.read_bytes()?;
            let Some(code) = extract_country_code(entry)? else {
                continue;
            };
            let normalized = code.trim().to_ascii_lowercase();
            if !needed_codes.contains(&normalized) {
                continue;
            }
            let domains = parse_geosite_entry(entry)?;
            result
                .entry(normalized)
                .or_insert_with(Vec::new)
                .extend(domains);
        } else {
            reader.skip_field(wire_type)?;
        }
    }
    Ok(result)
}

pub(crate) fn parse_geoip_list_bytes(
    bytes: &[u8],
    needed_codes: &HashSet<String>,
) -> Result<HashMap<String, RawGeoIp>> {
    let mut result = HashMap::new();
    if needed_codes.is_empty() {
        return Ok(result);
    }

    let mut reader = WireReader::new(bytes);
    while let Some((field, wire_type)) = reader.read_tag()? {
        if field == 1 && wire_type == WIRE_TYPE_BYTES {
            let entry = reader.read_bytes()?;
            let Some(code) = extract_country_code(entry)? else {
                continue;
            };
            let normalized = code.trim().to_ascii_lowercase();
            if !needed_codes.contains(&normalized) {
                continue;
            }
            let raw = parse_geoip_entry(entry)?;
            result.insert(normalized, raw);
        } else {
            reader.skip_field(wire_type)?;
        }
    }
    Ok(result)
}

fn extract_country_code(entry: &[u8]) -> Result<Option<&str>> {
    let mut reader = WireReader::new(entry);
    while let Some((field, wire_type)) = reader.read_tag()? {
        if field == 1 && wire_type == WIRE_TYPE_BYTES {
            let raw = reader.read_bytes()?;
            let text =
                std::str::from_utf8(raw).map_err(|_| anyhow!("geodata 分组名称不是有效 UTF-8"))?;
            return Ok(Some(text));
        }
        reader.skip_field(wire_type)?;
    }
    Ok(None)
}

fn parse_geosite_entry(entry: &[u8]) -> Result<Vec<RawGeoSiteDomain>> {
    let mut domains = Vec::new();
    let mut reader = WireReader::new(entry);
    while let Some((field, wire_type)) = reader.read_tag()? {
        if field == 2 && wire_type == WIRE_TYPE_BYTES {
            let raw = reader.read_bytes()?;
            domains.push(parse_geosite_domain(raw)?);
        } else {
            reader.skip_field(wire_type)?;
        }
    }
    Ok(domains)
}

fn parse_geosite_domain(bytes: &[u8]) -> Result<RawGeoSiteDomain> {
    let mut kind = GeoSiteDomainKind::Plain;
    let mut value = String::new();
    let mut attrs = Vec::new();
    let mut reader = WireReader::new(bytes);

    while let Some((field, wire_type)) = reader.read_tag()? {
        match (field, wire_type) {
            (1, WIRE_TYPE_VARINT) => {
                kind = match reader.read_varint()? {
                    0 => GeoSiteDomainKind::Plain,
                    1 => GeoSiteDomainKind::Regex,
                    2 => GeoSiteDomainKind::Domain,
                    3 => GeoSiteDomainKind::Full,
                    other => bail!("未知的 geosite 域名类型：{other}"),
                };
            }
            (2, WIRE_TYPE_BYTES) => {
                let raw = reader.read_bytes()?;
                value = std::str::from_utf8(raw)
                    .map_err(|_| anyhow!("geosite 域名值不是有效 UTF-8"))?
                    .to_owned();
            }
            (3, WIRE_TYPE_BYTES) => {
                let raw = reader.read_bytes()?;
                attrs.push(parse_geosite_attr(raw)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(RawGeoSiteDomain { kind, value, attrs })
}

fn parse_geosite_attr(bytes: &[u8]) -> Result<RawGeoSiteAttr> {
    let mut key = String::new();
    let mut bool_value = None;
    let mut reader = WireReader::new(bytes);

    while let Some((field, wire_type)) = reader.read_tag()? {
        match (field, wire_type) {
            (1, WIRE_TYPE_BYTES) => {
                let raw = reader.read_bytes()?;
                key = std::str::from_utf8(raw)
                    .map_err(|_| anyhow!("geosite 属性键不是有效 UTF-8"))?
                    .to_ascii_lowercase();
            }
            (2, WIRE_TYPE_VARINT) => {
                bool_value = Some(reader.read_varint()? != 0);
            }
            (3, WIRE_TYPE_VARINT) => {
                let _ = reader.read_varint()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(RawGeoSiteAttr { key, bool_value })
}

fn parse_geoip_entry(entry: &[u8]) -> Result<RawGeoIp> {
    let mut nets = Vec::new();
    let mut inverse_match = false;
    let mut reader = WireReader::new(entry);

    while let Some((field, wire_type)) = reader.read_tag()? {
        match (field, wire_type) {
            (2, WIRE_TYPE_BYTES) => {
                let raw = reader.read_bytes()?;
                if let Some(net) = parse_cidr_message(raw)? {
                    nets.push(net);
                }
            }
            (3, WIRE_TYPE_VARINT) => {
                inverse_match = reader.read_varint()? != 0;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(RawGeoIp {
        nets,
        inverse_match,
    })
}

fn parse_cidr_message(bytes: &[u8]) -> Result<Option<IpNet>> {
    let mut ip_bytes: Option<&[u8]> = None;
    let mut prefix: u32 = 0;
    let mut reader = WireReader::new(bytes);

    while let Some((field, wire_type)) = reader.read_tag()? {
        match (field, wire_type) {
            (1, WIRE_TYPE_BYTES) => {
                ip_bytes = Some(reader.read_bytes()?);
            }
            (2, WIRE_TYPE_VARINT) => {
                prefix = u32::try_from(reader.read_varint()?)
                    .map_err(|_| anyhow!("geoip CIDR 前缀长度溢出"))?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    let Some(ip_bytes) = ip_bytes else {
        return Ok(None);
    };
    let ip = match ip_bytes.len() {
        4 => {
            let octets: [u8; 4] = ip_bytes.try_into().expect("长度已校验为 4 字节");
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        16 => {
            let octets: [u8; 16] = ip_bytes.try_into().expect("长度已校验为 16 字节");
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        other => bail!("geoip CIDR 字节长度无效：{other}"),
    };
    let prefix_u8 =
        u8::try_from(prefix).map_err(|_| anyhow!("geoip CIDR 前缀超出范围：{prefix}"))?;
    let net =
        IpNet::new(ip, prefix_u8).map_err(|error| anyhow!("构造 geoip CIDR 失败：{error}"))?;
    Ok(Some(net))
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut value = 0_u64;
        let mut shift = 0_u32;
        for _ in 0..10 {
            let Some(&byte) = self.buf.get(self.pos) else {
                bail!("protobuf varint 意外截断");
            };
            self.pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        bail!("protobuf varint 超过 10 字节限制");
    }

    fn read_tag(&mut self) -> Result<Option<(u32, u8)>> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let raw = self.read_varint()?;
        let wire_type = (raw & 0x07) as u8;
        let field = u32::try_from(raw >> 3).map_err(|_| anyhow!("protobuf 字段编号溢出"))?;
        if field == 0 {
            bail!("protobuf 字段编号不能为 0");
        }
        Ok(Some((field, wire_type)))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len =
            usize::try_from(self.read_varint()?).map_err(|_| anyhow!("protobuf 字节长度溢出"))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow!("protobuf 字节偏移溢出"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| anyhow!("protobuf 长度前缀越界"))?;
        self.pos = end;
        Ok(slice)
    }

    fn skip_bytes(&mut self, len: usize) -> Result<()> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow!("protobuf 跳过偏移溢出"))?;
        if end > self.buf.len() {
            bail!("protobuf 固定长度字段越界");
        }
        self.pos = end;
        Ok(())
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<()> {
        match wire_type {
            WIRE_TYPE_VARINT => {
                let _ = self.read_varint()?;
                Ok(())
            }
            WIRE_TYPE_FIXED64 => self.skip_bytes(8),
            WIRE_TYPE_BYTES => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            WIRE_TYPE_FIXED32 => self.skip_bytes(4),
            other => bail!("不支持的 protobuf wire_type：{other}"),
        }
    }
}

#[cfg(test)]
#[path = "geodata_test.rs"]
mod tests;
