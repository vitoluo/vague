use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};

/// Windows 子进程作业守卫，确保主程序结束时终止完整子进程树。
pub struct ProcessJobGuard {
    job: OwnedHandle,
}

impl ProcessJobGuard {
    pub fn attach(child: &tokio::process::Child) -> Result<Self, std::io::Error> {
        // SAFETY: 两个参数均为文档允许的空指针；成功时返回当前线程拥有的新作业句柄。
        let raw_job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw_job.is_null() {
            return Err(last_error("创建子进程作业对象"));
        }
        // SAFETY: raw_job 是上方 CreateJobObjectW 成功返回且尚未包装或关闭的句柄，所有权转交给 OwnedHandle。
        let job = unsafe { OwnedHandle::from_raw_handle(raw_job) };

        // SAFETY: 该 Win32 结构由零初始化；所有字段均为可全零表示的整数或 POD 子结构。
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: job 是有效作业句柄；limits 指向大小匹配且在调用期间存活的结构。
        let configured = unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if configured == 0 {
            return Err(last_error("配置子进程作业对象"));
        }

        let process_handle = child
            .raw_handle()
            .ok_or_else(|| std::io::Error::other("子进程句柄已关闭"))?;
        // SAFETY: job 仍由 OwnedHandle 持有，process_handle 借自仍存活的 child，两个句柄在调用期间有效。
        let assigned = unsafe { AssignProcessToJobObject(job.as_raw_handle(), process_handle) };
        if assigned == 0 {
            return Err(last_error("关联子进程到作业对象"));
        }

        Ok(Self { job })
    }

    pub fn terminate(&self) -> Result<(), std::io::Error> {
        // SAFETY: self.job 始终持有该有效作业句柄，调用期间借用未关闭。
        let terminated = unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) };
        if terminated == 0 {
            return Err(last_error("终止子进程树"));
        }
        Ok(())
    }
}

fn last_error(operation: &str) -> std::io::Error {
    std::io::Error::other(format!(
        "{operation}失败：{}",
        std::io::Error::last_os_error()
    ))
}

#[cfg(test)]
#[path = "process_guard_test.rs"]
mod tests;
