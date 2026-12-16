use std::sync::OnceLock;

/// 全局监听器集成测试锁，防止同一进程内并发启动/停止全局代理监听相互干扰。
pub fn listener_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::const_new(()))
}
