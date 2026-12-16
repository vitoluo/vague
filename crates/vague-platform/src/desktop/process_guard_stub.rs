/// 非 Windows 平台由终端信号管理子进程生命周期。
pub struct ProcessJobGuard;

impl ProcessJobGuard {
    pub fn attach(_child: &tokio::process::Child) -> Result<Self, std::io::Error> {
        Ok(Self)
    }

    pub fn terminate(&self) -> Result<(), std::io::Error> {
        Ok(())
    }
}
