/// UWP 提权辅助进程退出码：载荷解析或校验失败。
pub const UWP_EXIT_PAYLOAD_INVALID: u8 = 10;
/// UWP 提权辅助进程退出码：枚举应用容器失败。
pub const UWP_EXIT_ENUM_FAILED: u8 = 11;
/// UWP 提权辅助进程退出码：未找到目标包族名。
pub const UWP_EXIT_PACKAGE_NOT_FOUND: u8 = 12;
/// UWP 提权辅助进程退出码：读取回环豁免配置失败。
pub const UWP_EXIT_GET_LOOPBACK_FAILED: u8 = 13;
/// UWP 提权辅助进程退出码：写入回环豁免配置失败。
pub const UWP_EXIT_SET_LOOPBACK_FAILED: u8 = 14;
/// 配置版本文件相对路径（相对于应用数据根）。
pub const CONFIG_VERSION_PATH: &str = "data/version";
