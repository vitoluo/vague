use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use super::*;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_geodata_test_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn push_tag(buf: &mut Vec<u8>, field: u32, wire_type: u8) {
    push_varint(buf, (u64::from(field) << 3) | u64::from(wire_type));
}

fn push_bytes(buf: &mut Vec<u8>, field: u32, payload: &[u8]) {
    push_tag(buf, field, WIRE_TYPE_BYTES);
    push_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

fn encode_attr(key: &str, bool_value: Option<bool>) -> Vec<u8> {
    let mut buf = Vec::new();
    push_bytes(&mut buf, 1, key.as_bytes());
    if let Some(val) = bool_value {
        push_tag(&mut buf, 2, WIRE_TYPE_VARINT);
        push_varint(&mut buf, u64::from(val));
    }
    buf
}

fn encode_domain(kind: u64, value: &str, attrs: &[(&str, Option<bool>)]) -> Vec<u8> {
    let mut buf = Vec::new();
    push_tag(&mut buf, 1, WIRE_TYPE_VARINT);
    push_varint(&mut buf, kind);
    push_bytes(&mut buf, 2, value.as_bytes());
    for (k, v) in attrs {
        push_bytes(&mut buf, 3, &encode_attr(k, *v));
    }
    buf
}

fn encode_geosite(code: &str, domains: Vec<Vec<u8>>) -> Vec<u8> {
    let mut buf = Vec::new();
    push_bytes(&mut buf, 1, code.as_bytes());
    for d in domains {
        push_bytes(&mut buf, 2, &d);
    }
    buf
}

fn encode_cidr(ip: IpAddr, prefix: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    match ip {
        IpAddr::V4(addr) => push_bytes(&mut buf, 1, &addr.octets()),
        IpAddr::V6(addr) => push_bytes(&mut buf, 1, &addr.octets()),
    }
    push_tag(&mut buf, 2, WIRE_TYPE_VARINT);
    push_varint(&mut buf, u64::from(prefix));
    buf
}

fn encode_geoip(code: &str, cidrs: &[(IpAddr, u32)], inverse: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    push_bytes(&mut buf, 1, code.as_bytes());
    for (ip, prefix) in cidrs {
        push_bytes(&mut buf, 2, &encode_cidr(*ip, *prefix));
    }
    if inverse {
        push_tag(&mut buf, 3, WIRE_TYPE_VARINT);
        push_varint(&mut buf, 1);
    }
    buf
}

fn geosite_query(code: &str, attrs: &[(&str, bool)]) -> GeoSiteQuery {
    GeoSiteQuery {
        code: code.to_owned(),
        attrs: attrs
            .iter()
            .map(|(name, negated)| GeoSiteAttrFilter {
                name: (*name).to_owned(),
                negated: *negated,
            })
            .collect(),
    }
}

#[test]
fn parses_geosite_on_demand_with_all_domain_types_and_attributes() {
    let dir = temp_dir("geosite");
    let geosite_path = dir.join("geosite.dat");
    let geoip_path = dir.join("geoip.dat");

    // 构造未引用条目（带非法 wire_type 跳过测试不进入解析）与被引用的 GOOGLE 条目。
    let mut ignored_entry = Vec::new();
    push_bytes(&mut ignored_entry, 1, b"UNUSED");
    push_bytes(&mut ignored_entry, 2, &encode_domain(2, "ignored.com", &[]));

    let google_entry = encode_geosite(
        "GOOGLE",
        vec![
            encode_domain(0, "googlevideo", &[("cn", Some(false))]),
            encode_domain(1, r"^mail\.google\.(com|co\.jp)$", &[]),
            encode_domain(2, "google.com", &[("cn", None)]),
            encode_domain(3, "g.cn", &[("cn", Some(true)), ("ads", Some(true))]),
        ],
    );

    let mut list = Vec::new();
    push_bytes(&mut list, 1, &ignored_entry);
    push_bytes(&mut list, 1, &google_entry);
    fs::write(&geosite_path, list).unwrap();

    let mut store = GeoDataStore::new(geosite_path, geoip_path);
    let q_all = geosite_query("google", &[]);
    let q_cn = geosite_query("google", &[("cn", false)]);
    let q_not_ads = geosite_query("google", &[("ads", true)]);
    let q_missing = geosite_query("nonexistent", &[]);
    store.ensure_geosites(&[
        q_all.clone(),
        q_cn.clone(),
        q_not_ads.clone(),
        q_missing.clone(),
    ]);

    let m_all = store.get_geosite(&q_all);
    assert_eq!(m_all.len(), 4);
    assert!(m_all.matches("www.google.com"));
    assert!(m_all.matches("mail.google.co.jp"));
    assert!(m_all.matches("sub.googlevideo.net"));
    assert!(m_all.matches("g.cn"));
    assert!(!m_all.matches("sub.g.cn"));
    assert!(!m_all.matches("unused.ignored.com"));

    let m_cn = store.get_geosite(&q_cn);
    assert_eq!(m_cn.len(), 2);
    assert!(m_cn.matches("maps.google.com"));
    assert!(m_cn.matches("g.cn"));
    assert!(!m_cn.matches("mail.google.co.jp"));
    assert!(!m_cn.matches("googlevideo.com"));

    let m_not_ads = store.get_geosite(&q_not_ads);
    assert_eq!(m_not_ads.len(), 3);
    assert!(m_not_ads.matches("google.com"));
    assert!(!m_not_ads.matches("g.cn"));

    let m_missing = store.get_geosite(&q_missing);
    assert!(m_missing.is_empty());
    assert!(!m_missing.matches("google.com"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parses_geoip_on_demand_including_ipv6_and_inverse_match() {
    let dir = temp_dir("geoip");
    let geosite_path = dir.join("geosite.dat");
    let geoip_path = dir.join("geoip.dat");

    let cn_entry = encode_geoip(
        "CN",
        &[
            (IpAddr::V4(Ipv4Addr::new(1, 2, 4, 0)), 24),
            (IpAddr::V6("2400:3200::".parse::<Ipv6Addr>().unwrap()), 32),
        ],
        false,
    );
    let not_cn_entry = encode_geoip(
        "NOT-CN",
        &[(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 0)), 24)],
        true,
    );
    let mut list = Vec::new();
    push_bytes(&mut list, 1, &cn_entry);
    push_bytes(&mut list, 1, &not_cn_entry);
    fs::write(&geoip_path, list).unwrap();

    let mut store = GeoDataStore::new(geosite_path, geoip_path);
    store.ensure_geoips(&["cn".to_owned(), "not-cn".to_owned(), "missing".to_owned()]);

    let cn = store.get_geoip("CN");
    assert_eq!(cn.len(), 2);
    assert!(cn.matches(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 8))));
    assert!(cn.matches("2400:3200::1".parse().unwrap()));
    assert!(!cn.matches(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    let not_cn = store.get_geoip("not-cn");
    assert!(!not_cn.matches(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 8))));
    assert!(not_cn.matches(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    let missing = store.get_geoip("missing");
    assert!(missing.is_empty());
    assert!(!missing.matches(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 8))));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn handles_missing_and_corrupted_geodata_gracefully() {
    let dir = temp_dir("corrupted");
    let geosite_path = dir.join("geosite.dat");
    let geoip_path = dir.join("geoip.dat");
    fs::write(&geosite_path, [0xff, 0xff, 0x01]).unwrap();
    // geoip_path 故意不创建

    let mut store = GeoDataStore::new(geosite_path.clone(), geoip_path.clone());
    let q = geosite_query("google", &[]);
    store.ensure_geosites(std::slice::from_ref(&q));
    store.ensure_geoips(&["cn".to_owned()]);

    assert!(store.get_geosite(&q).is_empty());
    assert!(store.get_geoip("cn").is_empty());

    // 修复损坏/缺失的 geodata 文件后再次 ensure 应能自动失效并加载新数据。
    let google_entry = encode_geosite("GOOGLE", vec![encode_domain(2, "google.com", &[])]);
    let mut gs_list = Vec::new();
    push_bytes(&mut gs_list, 1, &google_entry);
    fs::write(&geosite_path, gs_list).unwrap();

    let cn_entry = encode_geoip("CN", &[(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 0)), 24)], false);
    let mut gip_list = Vec::new();
    push_bytes(&mut gip_list, 1, &cn_entry);
    fs::write(&geoip_path, gip_list).unwrap();

    assert!(store.ensure_geosites(std::slice::from_ref(&q)));
    assert!(store.ensure_geoips(&["cn".to_owned()]));
    assert!(store.get_geosite(&q).matches("www.google.com"));
    assert!(
        store
            .get_geoip("cn")
            .matches(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 5)))
    );

    // 更新已有分组内容后（长度变化或显式 invalidate），原分组应重新加载最新规则。
    let google_updated = encode_geosite(
        "GOOGLE",
        vec![
            encode_domain(2, "google.com", &[]),
            encode_domain(2, "youtube.com", &[]),
        ],
    );
    let mut gs_list_v2 = Vec::new();
    push_bytes(&mut gs_list_v2, 1, &google_updated);
    fs::write(&geosite_path, gs_list_v2).unwrap();
    assert!(store.ensure_geosites(std::slice::from_ref(&q)));
    assert!(store.get_geosite(&q).matches("www.youtube.com"));

    let cn_updated = encode_geoip(
        "CN",
        &[
            (IpAddr::V4(Ipv4Addr::new(1, 2, 4, 0)), 24),
            (IpAddr::V4(Ipv4Addr::new(114, 114, 114, 0)), 24),
        ],
        false,
    );
    let mut gip_list_v2 = Vec::new();
    push_bytes(&mut gip_list_v2, 1, &cn_updated);
    fs::write(&geoip_path, gip_list_v2).unwrap();
    store.invalidate();
    store.ensure_geoips(&["cn".to_owned()]);
    assert!(
        store
            .get_geoip("cn")
            .matches(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parses_local_sample_geodata_if_present() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent().unwrap().parent().unwrap();
    let geosite = root.join("target/debug/resources/clash/geosite.dat");
    let geoip = root.join("target/debug/resources/clash/geoip.dat");
    if !geosite.exists() || !geoip.exists() {
        return;
    }

    let mut store = GeoDataStore::new(geosite, geoip);
    let q_google = geosite_query("google", &[]);
    let q_google_cn = geosite_query("google", &[("cn", false)]);
    store.ensure_geosites(&[q_google.clone(), q_google_cn.clone()]);
    store.ensure_geoips(&["cn".to_owned(), "cloudflare".to_owned()]);

    let google = store.get_geosite(&q_google);
    assert!(!google.is_empty());
    assert!(google.matches("www.google.com"));
    assert!(!store.get_geosite(&q_google_cn).is_empty());
    assert!(!store.get_geoip("cn").is_empty());
    assert!(!store.get_geoip("cloudflare").is_empty());
}

#[test]
fn transactional_refresh_and_reload_preserve_previous_cache_on_corrupted_file() {
    let dir = temp_dir("transactional_preserve");
    let geosite_path = dir.join("geosite.dat");
    let geoip_path = dir.join("geoip.dat");

    let google_v1 = encode_geosite("GOOGLE", vec![encode_domain(2, "google.com", &[])]);
    let mut gs_v1 = Vec::new();
    push_bytes(&mut gs_v1, 1, &google_v1);
    fs::write(&geosite_path, &gs_v1).unwrap();

    let cn_v1 = encode_geoip("CN", &[(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 0)), 24)], false);
    let mut gip_v1 = Vec::new();
    push_bytes(&mut gip_v1, 1, &cn_v1);
    fs::write(&geoip_path, &gip_v1).unwrap();

    let mut store = GeoDataStore::new(geosite_path.clone(), geoip_path.clone());
    let q = geosite_query("google", &[]);
    store.ensure_geosites(std::slice::from_ref(&q));
    store.ensure_geoips(&["cn".to_owned()]);
    assert!(store.get_geosite(&q).matches("www.google.com"));
    assert!(
        store
            .get_geoip("cn")
            .matches(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 8)))
    );

    // 写入损坏文件：ensure 与 reload 均返回 false，且保留旧有效匹配器与旧指纹。
    fs::write(&geosite_path, [0xff, 0xff, 0x01, 0x02]).unwrap();
    fs::write(&geoip_path, [0xff, 0xff, 0x03, 0x04]).unwrap();

    assert!(!store.ensure_geosites(std::slice::from_ref(&q)));
    assert!(!store.ensure_geoips(&["cn".to_owned()]));
    assert!(store.geosite.last_failed_fingerprint.is_some());
    assert!(store.geoip.last_failed_fingerprint.is_some());
    assert!(store.get_geosite(&q).matches("www.google.com"));
    assert!(
        store
            .get_geoip("cn")
            .matches(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 8)))
    );

    // 相同损坏指纹二次检查直接跳过，不丢失旧缓存；显式 reload 同样保旧。
    assert!(!store.ensure_geosites(std::slice::from_ref(&q)));
    assert!(!store.reload_geosites(std::slice::from_ref(&q)));
    assert!(!store.reload_geoips(&["cn".to_owned()]));
    assert!(store.get_geosite(&q).matches("www.google.com"));
    assert!(
        store
            .get_geoip("cn")
            .matches(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 8)))
    );

    // 写入合法新版文件：事务替换生效并清空失败指纹。
    let google_v2 = encode_geosite("GOOGLE", vec![encode_domain(2, "youtube.com", &[])]);
    let mut gs_v2 = Vec::new();
    push_bytes(&mut gs_v2, 1, &google_v2);
    fs::write(&geosite_path, &gs_v2).unwrap();

    let cn_v2 = encode_geoip(
        "CN",
        &[(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 0)), 24)],
        false,
    );
    let mut gip_v2 = Vec::new();
    push_bytes(&mut gip_v2, 1, &cn_v2);
    fs::write(&geoip_path, &gip_v2).unwrap();

    assert!(store.ensure_geosites(std::slice::from_ref(&q)));
    assert!(store.ensure_geoips(&["cn".to_owned()]));
    assert!(store.geosite.last_failed_fingerprint.is_none());
    assert!(store.geoip.last_failed_fingerprint.is_none());
    assert!(store.get_geosite(&q).matches("www.youtube.com"));
    assert!(
        store
            .get_geoip("cn")
            .matches(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn empty_paths_skip_loading_without_failure_state() {
    let mut store = GeoDataStore::new(PathBuf::new(), PathBuf::new());
    let q = geosite_query("cn", &[]);

    assert!(!store.ensure_geosites(std::slice::from_ref(&q)));
    assert!(!store.ensure_geoips(&["cn".to_owned()]));
    assert!(!store.reload_geosites(std::slice::from_ref(&q)));
    assert!(!store.reload_geoips(&["cn".to_owned()]));
    assert!(!store.geosite.load_failed);
    assert!(!store.geoip.load_failed);
    assert!(store.get_geosite(&q).is_empty());
    assert!(store.get_geoip("cn").is_empty());
}

#[test]
fn subset_ensure_on_fingerprint_change_preserves_other_cached_keys() {
    let dir = temp_dir("subset_preserve");
    let geosite_path = dir.join("geosite.dat");
    let geoip_path = dir.join("geoip.dat");

    let mut gs_v1 = Vec::new();
    push_bytes(
        &mut gs_v1,
        1,
        &encode_geosite("CN", vec![encode_domain(2, "cn-v1.example", &[])]),
    );
    push_bytes(
        &mut gs_v1,
        1,
        &encode_geosite("GOOGLE", vec![encode_domain(2, "google-v1.example", &[])]),
    );
    fs::write(&geosite_path, &gs_v1).unwrap();

    let mut gip_v1 = Vec::new();
    push_bytes(
        &mut gip_v1,
        1,
        &encode_geoip("CN", &[(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 0)), 24)], false),
    );
    push_bytes(
        &mut gip_v1,
        1,
        &encode_geoip("US", &[(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 0)), 24)], false),
    );
    fs::write(&geoip_path, &gip_v1).unwrap();

    let mut store = GeoDataStore::new(geosite_path.clone(), geoip_path.clone());
    let q_cn = geosite_query("cn", &[]);
    let q_google = geosite_query("google", &[]);
    store.ensure_geosites(&[q_cn.clone(), q_google.clone()]);
    store.ensure_geoips(&["cn".to_owned(), "us".to_owned()]);

    // 更新文件指纹后，仅以子集键调用 ensure_* 必须保留并重载其他调用方已缓存的键。
    let mut gs_v2 = Vec::new();
    push_bytes(
        &mut gs_v2,
        1,
        &encode_geosite("CN", vec![encode_domain(2, "cn-v2-longer.example", &[])]),
    );
    push_bytes(
        &mut gs_v2,
        1,
        &encode_geosite("GOOGLE", vec![encode_domain(2, "google-v2-longer.example", &[])]),
    );
    fs::write(&geosite_path, &gs_v2).unwrap();

    let mut gip_v2 = Vec::new();
    push_bytes(
        &mut gip_v2,
        1,
        &encode_geoip(
            "CN",
            &[
                (IpAddr::V4(Ipv4Addr::new(1, 2, 4, 0)), 24),
                (IpAddr::V4(Ipv4Addr::new(114, 114, 114, 0)), 24),
            ],
            false,
        ),
    );
    push_bytes(
        &mut gip_v2,
        1,
        &encode_geoip("US", &[(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 0)), 24)], false),
    );
    fs::write(&geoip_path, &gip_v2).unwrap();

    assert!(store.ensure_geosites(std::slice::from_ref(&q_google)));
    assert!(store.ensure_geoips(&["us".to_owned()]));
    assert!(store.get_geosite(&q_google).matches("google-v2-longer.example"));
    assert!(store.get_geosite(&q_cn).matches("cn-v2-longer.example"));
    assert!(
        store
            .get_geoip("us")
            .matches(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)))
    );
    assert!(
        store
            .get_geoip("cn")
            .matches(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)))
    );

    let _ = fs::remove_dir_all(&dir);
}
