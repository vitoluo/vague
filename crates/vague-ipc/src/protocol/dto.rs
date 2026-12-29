use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// 当前已加载规则列表快照单条记录。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleSnapshotEntry {
    pub index: usize,
    pub rule_type: String,
    pub payload: String,
    pub outbound: String,
    pub size: i64,
}

/// 连接进入核心的入站来源。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum InboundType {
    Http,
    Tun,
    Internal,
}

/// 连接传输层协议类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkType {
    Tcp,
    Udp,
}

/// 单条活跃连接的完整状态快照。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub id: u64,
    pub inbound_type: InboundType,
    pub network: NetworkType,
    pub host: String,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: u16,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub rule_type: String,
    pub rule_payload: String,
    pub outbound: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub upload_rate: u64,
    pub download_rate: u64,
    pub start_time: String,
}

/// 全局实时流量速率与累计字节汇总。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrafficSummary {
    pub upload_rate: u64,
    pub download_rate: u64,
    pub total_upload: u64,
    pub total_download: u64,
}

/// 追踪器全局快照（包含流量汇总、活跃连接与本采样间隔内已关闭连接）。
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrackerSnapshot {
    pub summary: TrafficSummary,
    pub connections: Vec<ConnectionSnapshot>,
    #[serde(default)]
    pub closed_connections: Vec<ConnectionSnapshot>,
}
