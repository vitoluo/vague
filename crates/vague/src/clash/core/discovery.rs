use std::net::TcpListener;
use std::path::{Path, PathBuf};

use crate::config::app_config as config;
use crate::consts::CLASH_DIR;

use super::super::config_merge;
use super::types::{CoreError, CorePorts, PortReservation};

// 查找 resources/clash 下的平台核心文件。
pub fn find_core(root: &Path) -> Result<Option<PathBuf>, CoreError> {
    let file_name = format!("clash{}", std::env::consts::EXE_SUFFIX);
    let path = root.join(CLASH_DIR).join(&file_name);
    if path
        .try_exists()
        .map_err(|error| CoreError::Io("检查核心文件失败".into(), error))?
    {
        return Ok(Some(path));
    }

    let executable_root = std::env::current_exe()
        .map_err(|error| CoreError::Io("获取当前程序路径失败".into(), error))?;
    let executable_root = executable_root
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            CoreError::Io(
                "获取当前程序目录失败".into(),
                std::io::Error::new(std::io::ErrorKind::NotFound, "可执行文件没有父目录"),
            )
        })?;
    let path = executable_root.join(CLASH_DIR).join(file_name);
    Ok(path
        .try_exists()
        .map_err(|error| CoreError::Io("检查随程序分发的核心文件失败".into(), error))?
        .then_some(path))
}

// 从操作系统随机源生成标准 Base64 敏感值。
pub(super) fn generate_secret(byte_count: usize) -> Result<config_merge::SensitiveString, CoreError> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use rand::RngExt;

    let mut bytes = vec![0_u8; byte_count];
    rand::rng().fill(&mut bytes);
    config_merge::SensitiveString::new(STANDARD.encode(bytes))
}

fn generate_listener_name() -> String {
    use rand::RngExt;

    let mut bytes = [0_u8; 16];
    rand::rng().fill(&mut bytes);
    let mut name = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut name, "{byte:02x}");
    }
    name
}

// 通过操作系统分配回环端口；可选检查 UDP 并排除已分配端口。
fn find_free_port(excluded: &[u16], require_udp: bool) -> Result<PortReservation, CoreError> {
    let mut unavailable = excluded.to_vec();
    for _ in 0..32 {
        let tcp = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|error| CoreError::Io("系统分配核心端口失败".into(), error))?;
        let port = tcp
            .local_addr()
            .map_err(|error| CoreError::Io("读取系统分配端口失败".into(), error))?
            .port();
        if unavailable.contains(&port) {
            continue;
        }
        let udp = if require_udp {
            match std::net::UdpSocket::bind(("127.0.0.1", port)) {
                Ok(socket) => Some(socket),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    unavailable.push(port);
                    continue;
                }
                Err(error) => return Err(CoreError::Io("检查内部 UDP 端口失败".into(), error)),
            }
        } else {
            None
        };
        return Ok(PortReservation {
            port,
            _tcp: tcp,
            _udp: udp,
        });
    }
    Err(CoreError::Io(
        "系统未分配出可用核心端口".into(),
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "端口分配重试次数已耗尽",
        ),
    ))
}

/// 核心端口分配租约，在 `spawn_core_process` 前释放以缩小 TOCTOU 抢占窗口。
pub(super) struct CorePortReservations {
    pub(super) ports: CorePorts,
    _controller: PortReservation,
    _inbound: PortReservation,
}

pub(super) fn allocate_core_ports() -> Result<CorePortReservations, CoreError> {
    let controller = find_free_port(&[], false)?;
    let inbound = find_free_port(&[controller.port], true)?;
    Ok(CorePortReservations {
        ports: CorePorts {
            controller: controller.port,
            inbound: inbound.port,
        },
        _controller: controller,
        _inbound: inbound,
    })
}

pub(super) fn prepare_runtime_candidate(
    root: &Path,
    cfg: &config::AppConfig,
    ports: CorePorts,
) -> Result<config_merge::RuntimeCandidate, CoreError> {
    let listener = config_merge::ControlledListener::new(
        generate_listener_name(),
        std::net::SocketAddr::from(([127, 0, 0, 1], ports.inbound)),
        generate_secret(16)?,
    )?;
    let controller = config_merge::ControllerEndpoint::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], ports.controller)),
        generate_secret(32)?,
    )?;
    config_merge::merge_config(root, cfg, listener, controller)
}
