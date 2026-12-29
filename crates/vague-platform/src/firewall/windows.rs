use std::{
    ffi::OsString,
    io,
    os::windows::ffi::OsStrExt,
    os::windows::io::{AsRawHandle, RawHandle},
    ptr,
};

use wfp::{
    ActionType, AppIdConditionBuilder, FilterBuilder, FilterEngine, FilterEngineBuilder,
    FilterWeight, Layer, LoopbackConditionBuilder, PortConditionBuilder, ProtocolConditionBuilder,
    SubLayerBuilder, Transaction,
};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_PERMIT, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT8,
    FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_VALUE0, FWP_VALUE0_0,
    FWPM_CONDITION_ARRIVAL_INTERFACE_INDEX, FWPM_CONDITION_EMBEDDED_PROTOCOL,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_CONDITION_NEXTHOP_INTERFACE_INDEX, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER0, FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
    FWPM_LAYER_INBOUND_ICMP_ERROR_V6, FwpmFilterAdd0,
};
use windows_sys::core::GUID;

// Windows SDK fwpmu.h 将 ICMP 类型与代码条件宏映射到局部/远端端口 GUID（类型均为 FWP_UINT16）。
const FWPM_CONDITION_ICMP_TYPE: GUID = FWPM_CONDITION_IP_LOCAL_PORT;
const FWPM_CONDITION_ICMP_CODE: GUID = FWPM_CONDITION_IP_REMOTE_PORT;

const TCP_PROTOCOL: u8 = 6;
const UDP_PROTOCOL: u8 = 17;
const ICMPV4_DST_UNREACHABLE: u16 = 3;
const ICMPV4_PORT_UNREACHABLE: u16 = 3;
const ICMPV6_DST_UNREACHABLE: u16 = 1;
const ICMPV6_PORT_UNREACHABLE: u16 = 4;
const FILTER_WEIGHT_ALLOW: u64 = u64::MAX;
const FILTER_WEIGHT_BLOCK: u64 = u64::MAX - 1;
const SUBLAYER_WEIGHT: u16 = u16::MAX;

#[derive(Clone, Copy)]
struct IcmpUnreachableTarget {
    layer_key: GUID,
    icmp_type: u16,
    icmp_code: u16,
    name: &'static str,
}

const ICMP_UNREACHABLE_TARGETS: [IcmpUnreachableTarget; 2] = [
    IcmpUnreachableTarget {
        layer_key: FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
        icmp_type: ICMPV4_DST_UNREACHABLE,
        icmp_code: ICMPV4_PORT_UNREACHABLE,
        name: "放行 TUN 入站 UDP 端口不可达 (ICMPv4)",
    },
    IcmpUnreachableTarget {
        layer_key: FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
        icmp_type: ICMPV6_DST_UNREACHABLE,
        icmp_code: ICMPV6_PORT_UNREACHABLE,
        name: "放行 TUN 入站 UDP 端口不可达 (ICMPv6)",
    },
];

const FILTER_TARGETS: [(Layer, Transport); 4] = [
    (Layer::ConnectV4, Transport::Tcp),
    (Layer::ConnectV4, Transport::Udp),
    (Layer::ConnectV6, Transport::Tcp),
    (Layer::ConnectV6, Transport::Udp),
];

/// Windows Filtering Platform 动态会话参数。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsFirewallConfig {
    pub sublayer_name: String,
    pub description: String,
    pub port: u16,
    pub allow_app_paths: Vec<std::path::PathBuf>,
    pub next_hop_if_index: u32,
}

/// 持有动态 WFP 会话及其过滤器。
pub struct WindowsFirewall {
    engine: Option<FilterEngine>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn condition(self) -> wfp::Condition {
        match self {
            Self::Tcp => ProtocolConditionBuilder::tcp().build(),
            Self::Udp => ProtocolConditionBuilder::udp().build(),
        }
    }

    fn protocol_number(self) -> u8 {
        match self {
            Self::Tcp => TCP_PROTOCOL,
            Self::Udp => UDP_PROTOCOL,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

impl WindowsFirewall {
    pub fn install(config: WindowsFirewallConfig) -> io::Result<Self> {
        if config.sublayer_name.is_empty()
            || config.description.is_empty()
            || config.port == 0
            || config.next_hop_if_index == 0
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "WFP 参数无效"));
        }

        let mut engine = FilterEngineBuilder::default().dynamic().open()?;
        let engine_handle = engine.as_raw_handle();
        let transaction = Transaction::new(&mut engine)?;
        let sublayer = wfp::Guid::from_u128(rand::random::<u128>().max(1));

        SubLayerBuilder::default()
            .name(&config.sublayer_name)
            .description(&config.description)
            .guid(sublayer)
            .weight(SUBLAYER_WEIGHT)
            .add(&transaction)?;

        let app_conditions = config
            .allow_app_paths
            .iter()
            .map(|path| {
                AppIdConditionBuilder::default()
                    .equal(path.as_os_str())
                    .map(wfp::AppIdConditionBuilder::build)
            })
            .collect::<io::Result<Vec<_>>>()?;

        for (layer, transport) in FILTER_TARGETS {
            add_rule(
                &transaction,
                sublayer,
                layer,
                transport,
                config.port,
                ActionType::Permit,
                FILTER_WEIGHT_ALLOW,
                "放行回环流量",
                vec![LoopbackConditionBuilder::default().build()],
                "允许回环流量",
            )?;

            for app_condition in &app_conditions {
                add_rule(
                    &transaction,
                    sublayer,
                    layer,
                    transport,
                    config.port,
                    ActionType::Permit,
                    FILTER_WEIGHT_ALLOW,
                    "放行指定应用流量",
                    vec![app_condition.clone()],
                    "允许配置的应用流量",
                )?;
            }

            add_next_hop_rule(
                engine_handle,
                sublayer,
                layer,
                transport,
                config.port,
                config.next_hop_if_index,
            )?;

            add_rule(
                &transaction,
                sublayer,
                layer,
                transport,
                config.port,
                ActionType::Block,
                FILTER_WEIGHT_BLOCK,
                "阻断其他流量",
                Vec::new(),
                "阻断未命中放行规则的流量",
            )?;
        }

        // 在高优先级动态子层为本机 TUN 接口添加入站 UDP ICMP 端口不可达 Hard Permit，
        // 避免 Windows Defender 防火墙默认 Query User 阻断 TUN 反向注入的 ICMP 错误报文。
        add_tun_icmp_unreachable_rules(engine_handle, sublayer, config.next_hop_if_index)?;

        transaction.commit()?;
        Ok(Self {
            engine: Some(engine),
        })
    }

    pub fn cleanup(&mut self) -> io::Result<()> {
        // wfp 仅在 FilterEngine::drop 中关闭动态会话，且不公开关闭状态。
        drop(self.engine.take());
        Ok(())
    }
}

impl Drop for WindowsFirewall {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "WFP 规则注册封装需传入子层、网络层、传输协议、端口、动作、权重与规则名"
)]
fn add_rule(
    transaction: &Transaction<'_>,
    sublayer: wfp::Guid,
    layer: Layer,
    transport: Transport,
    port: u16,
    action: ActionType,
    weight: u64,
    name: &str,
    extra_conditions: Vec<wfp::Condition>,
    description: &str,
) -> io::Result<()> {
    let name = filter_name(name, layer, transport);
    let mut filter = FilterBuilder::default()
        .name(name)
        .description(description)
        .action(action)
        .layer(layer)
        .sublayer(sublayer)
        .weight(FilterWeight::Exact(weight))
        .condition(PortConditionBuilder::remote().equal(port).build())
        .condition(transport.condition());
    for condition in extra_conditions {
        filter = filter.condition(condition);
    }
    filter.add(transaction)?;
    Ok(())
}

fn add_next_hop_rule(
    engine_handle: RawHandle,
    sublayer: wfp::Guid,
    layer: Layer,
    transport: Transport,
    port: u16,
    interface_index: u32,
) -> io::Result<()> {
    let name = filter_name("放行指定路由接口流量", layer, transport)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let description = "允许配置的路由接口流量"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut conditions = [
        next_hop_condition(interface_index),
        remote_port_condition(port),
        protocol_condition(transport.protocol_number()),
    ];
    let mut weight = FILTER_WEIGHT_ALLOW;
    let mut filter = FWPM_FILTER0::default();
    filter.displayData.name = name.as_ptr() as *mut _;
    filter.displayData.description = description.as_ptr() as *mut _;
    filter.layerKey = layer.guid().into();
    filter.subLayerKey = sublayer.into();
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 {
            uint64: &mut weight,
        },
    };
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = conditions.as_mut_ptr();
    filter.action.r#type = FWP_ACTION_PERMIT;
    let mut filter_id = 0;
    // SAFETY: 字符串、权重和条件缓冲区在同步添加调用期间保持有效。
    let status = unsafe { FwpmFilterAdd0(engine_handle, &filter, ptr::null_mut(), &mut filter_id) };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn next_hop_condition(interface_index: u32) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_NEXTHOP_INTERFACE_INDEX,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: interface_index,
            },
        },
    }
}

fn remote_port_condition(port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}

fn protocol_condition(protocol: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
        },
    }
}

fn add_tun_icmp_unreachable_rules(
    engine_handle: RawHandle,
    sublayer: wfp::Guid,
    interface_index: u32,
) -> io::Result<()> {
    for target in ICMP_UNREACHABLE_TARGETS {
        add_icmp_unreachable_rule(engine_handle, sublayer, interface_index, target)?;
    }
    Ok(())
}

fn add_icmp_unreachable_rule(
    engine_handle: RawHandle,
    sublayer: wfp::Guid,
    interface_index: u32,
    target: IcmpUnreachableTarget,
) -> io::Result<()> {
    let name = encode_wide_nul(target.name);
    let description =
        encode_wide_nul("允许 TUN 反向注入的 UDP 端口不可达 ICMP 报文投递至本机套接字");
    let mut conditions = build_icmp_unreachable_conditions(interface_index, target);
    let mut weight = FILTER_WEIGHT_ALLOW;
    let mut filter = FWPM_FILTER0::default();
    filter.displayData.name = name.as_ptr() as *mut _;
    filter.displayData.description = description.as_ptr() as *mut _;
    filter.layerKey = target.layer_key;
    filter.subLayerKey = sublayer.into();
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 {
            uint64: &mut weight,
        },
    };
    // 清除下层写权限形成 Hard Permit，防止低优先级 FWPM_SUBLAYER_MPSSVC_WF 的 Query User 覆写阻断。
    filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = conditions.as_mut_ptr();
    filter.action.r#type = FWP_ACTION_PERMIT;
    let mut filter_id = 0;
    // SAFETY: 名称、描述、权重和条件数组在同步调用期间保持有效。
    let status = unsafe { FwpmFilterAdd0(engine_handle, &filter, ptr::null_mut(), &mut filter_id) };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn build_icmp_unreachable_conditions(
    interface_index: u32,
    target: IcmpUnreachableTarget,
) -> [FWPM_FILTER_CONDITION0; 4] {
    [
        arrival_interface_condition(interface_index),
        embedded_protocol_condition(UDP_PROTOCOL),
        icmp_type_condition(target.icmp_type),
        icmp_code_condition(target.icmp_code),
    ]
}

fn arrival_interface_condition(interface_index: u32) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ARRIVAL_INTERFACE_INDEX,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: interface_index,
            },
        },
    }
}

fn embedded_protocol_condition(protocol: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_EMBEDDED_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
        },
    }
}

fn icmp_type_condition(icmp_type: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ICMP_TYPE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: icmp_type },
        },
    }
}

fn icmp_code_condition(icmp_code: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ICMP_CODE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: icmp_code },
        },
    }
}

fn encode_wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn filter_name(prefix: &str, layer: Layer, transport: Transport) -> OsString {
    let family = match layer {
        Layer::ConnectV4 => "IPv4",
        Layer::ConnectV6 => "IPv6",
        _ => unreachable!(),
    };
    OsString::from(format!("{prefix} ({family}, {})", transport.label()))
}

#[cfg(test)]
#[path = "windows_test.rs"]
mod tests;
