use super::*;
use std::time::Duration;

#[test]
fn closes_job_and_reaps_attached_process() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("创建作业对象测试运行时失败")
        .block_on(async {
            let mut child = tokio::process::Command::new("cmd")
                .args(["/C", "ping -n 30 127.0.0.1 >NUL"])
                .spawn()
                .expect("启动作业对象测试进程失败");
            let guard = ProcessJobGuard::attach(&child).expect("关联作业对象测试进程失败");
            drop(guard);
            tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .expect("关闭作业对象后核心进程未及时退出")
                .expect("回收作业对象测试进程失败");
        });
}
