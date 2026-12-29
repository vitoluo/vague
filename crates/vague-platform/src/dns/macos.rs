use std::{
    ffi::{CStr, CString, c_void},
    io,
    net::{Ipv4Addr, Ipv6Addr},
    ptr::null_mut,
    sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError},
    thread::{self, JoinHandle},
    time::Duration,
};

use core_foundation::{
    array::CFArray,
    base::{CFEqual, CFType, TCFType, kCFAllocatorDefault},
    dictionary::CFDictionary,
    number::CFNumber,
    runloop::{
        CFRunLoop, CFRunLoopRunResult, CFRunLoopSource, CFRunLoopSourceContext,
        CFRunLoopSourceCreate, CFRunLoopSourceSignal, CFRunLoopWakeUp, kCFRunLoopCommonModes,
        kCFRunLoopDefaultMode,
    },
    string::CFString,
};
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    #[link_name = "SCError"]
    fn sc_error() -> i32;
}

/// macOS DNS 服务监听与配置参数。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacosSystemDnsConfig {
    pub store_name: String,
    pub service_key: String,
    pub interface_name: String,
    pub interface_index: u32,
    pub ipv4_dns: Ipv4Addr,
    pub ipv6_dns: Option<Ipv6Addr>,
}

/// 持有动态存储监听器及其写入的 DNS 值。
pub struct MacosSystemDns {
    commands: Sender<Command>,
    wakeup: RunLoopWakeup,
    watcher: Option<JoinHandle<()>>,
    finished: bool,
}

#[derive(Clone)]
struct RunLoopWakeup {
    run_loop: CFRunLoop,
    source: CFRunLoopSource,
}

// SAFETY: 句柄在整个生命周期内持有 run loop 和 source。source 没有 context 或 Rust 回调数据，
// 回调为空操作；Core Foundation 允许从其他线程 signal source 并唤醒 run loop。
unsafe impl Send for RunLoopWakeup {}
// SAFETY: 共享操作只 signal 被持有的 source 或唤醒被持有的 run loop。
unsafe impl Sync for RunLoopWakeup {}

enum Command {
    Restore(SyncSender<io::Result<()>>),
}

impl RunLoopWakeup {
    fn new(run_loop: CFRunLoop) -> Option<Self> {
        let mut context = CFRunLoopSourceContext {
            version: 0,
            info: null_mut(),
            retain: None,
            release: None,
            copyDescription: None,
            equal: None,
            hash: None,
            schedule: None,
            cancel: None,
            perform: ignore_wakeup,
        };
        // SAFETY: `context` 为有效栈上结构体，回调函数无 Rust 引用捕获且返回后不保留指针。
        let source_ref = unsafe { CFRunLoopSourceCreate(kCFAllocatorDefault, 0, &mut context) };
        if source_ref.is_null() {
            return None;
        }
        // SAFETY: `source_ref` 非空且遵循 Create 规则移交所有权给 `CFRunLoopSource`。
        let source = unsafe { CFRunLoopSource::wrap_under_create_rule(source_ref) };
        // SAFETY: `kCFRunLoopCommonModes` 为 CoreFoundation 提供的不可变全局常量。
        run_loop.add_source(&source, unsafe { kCFRunLoopCommonModes });
        Some(Self { run_loop, source })
    }

    fn wake(&self) {
        // SAFETY: `self.source` 与 `self.run_loop` 由本结构体持有且有效，CoreFoundation 允许跨线程唤醒。
        unsafe {
            CFRunLoopSourceSignal(self.source.as_concrete_TypeRef());
            CFRunLoopWakeUp(self.run_loop.as_concrete_TypeRef());
        }
    }
}

extern "C" fn ignore_wakeup(_: *const c_void) {}

fn run_current_thread_for_result(duration: Duration) -> CFRunLoopRunResult {
    // SAFETY: `kCFRunLoopDefaultMode` 为 CoreFoundation 提供的不可变全局常量。
    CFRunLoop::run_in_mode(unsafe { kCFRunLoopDefaultMode }, duration, true)
}

#[cfg(test)]
fn run_current_thread_for(duration: Duration) {
    let _ = run_current_thread_for_result(duration);
}

struct WatchContext {
    service_key: String,
    interface_name: CString,
    interface_index: u32,
    ipv4_dns: Ipv4Addr,
    ipv6_dns: Option<Ipv6Addr>,
    on_error: std::sync::Arc<dyn Fn(io::Error) + Send + Sync>,
}

impl MacosSystemDns {
    pub fn install(
        config: MacosSystemDnsConfig,
        on_error: impl Fn(io::Error) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let interface_name = CString::new(config.interface_name.as_str())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "macOS 网络接口名称无效"))?;
        let (commands, receiver) = mpsc::channel();
        let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
        let watcher = thread::Builder::new()
            .name("system-dns-watcher".to_owned())
            .spawn(move || {
                worker(
                    config,
                    interface_name,
                    receiver,
                    ready_sender,
                    std::sync::Arc::new(on_error),
                );
            })?;

        match ready_receiver.recv() {
            Ok(Ok(wakeup)) => Ok(Self {
                commands,
                wakeup,
                watcher: Some(watcher),
                finished: false,
            }),
            Ok(Err(error)) => {
                let _ = watcher.join();
                Err(error)
            }
            Err(error) => {
                let _ = watcher.join();
                Err(io::Error::other(format!("启动系统 DNS 监听失败：{error}")))
            }
        }
    }

    pub fn restore(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        let (result_sender, result_receiver) = mpsc::sync_channel(1);
        self.commands
            .send(Command::Restore(result_sender))
            .map_err(|error| io::Error::other(format!("停止系统 DNS 监听失败：{error}")))?;
        self.wakeup.wake();
        result_receiver
            .recv()
            .map_err(|error| io::Error::other(format!("恢复系统 DNS 配置失败：{error}")))??;
        if let Some(watcher) = self.watcher.take() {
            watcher
                .join()
                .map_err(|_| io::Error::other("系统 DNS 监听线程异常退出"))?;
        }
        self.finished = true;
        Ok(())
    }
}

impl Drop for MacosSystemDns {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn worker(
    config: MacosSystemDnsConfig,
    interface_name: CString,
    commands: Receiver<Command>,
    ready: SyncSender<io::Result<RunLoopWakeup>>,
    on_error: std::sync::Arc<dyn Fn(io::Error) + Send + Sync>,
) {
    let context = SCDynamicStoreCallBackContext {
        callout: reapply_dns,
        info: WatchContext {
            service_key: config.service_key.clone(),
            interface_name: interface_name.clone(),
            interface_index: config.interface_index,
            ipv4_dns: config.ipv4_dns,
            ipv6_dns: config.ipv6_dns,
            on_error: on_error.clone(),
        },
    };
    let Some(store) = SCDynamicStoreBuilder::new(config.store_name.as_str())
        .session_keys(true)
        .callback_context(context)
        .build()
    else {
        let _ = ready.send(Err(io::Error::other("创建系统 DNS 动态存储失败")));
        return;
    };
    if let Err(error) = write_dns(&store, &config, &interface_name) {
        let _ = ready.send(Err(error));
        return;
    }
    let (keys, patterns) = notification_keys(&config.service_key);
    if !store.set_notification_keys(&keys, &patterns) {
        let _ = remove_dns(&store, &config.service_key);
        let _ = ready.send(Err(io::Error::other("监听网络配置变化失败")));
        return;
    }
    let Some(source) = store.create_run_loop_source() else {
        let _ = remove_dns(&store, &config.service_key);
        let _ = ready.send(Err(io::Error::other("创建网络配置监听源失败")));
        return;
    };
    let run_loop = CFRunLoop::get_current();
    // SAFETY: `kCFRunLoopCommonModes` 为 CoreFoundation 提供的不可变全局常量。
    run_loop.add_source(&source, unsafe { kCFRunLoopCommonModes });
    let Some(wakeup) = RunLoopWakeup::new(run_loop.clone()) else {
        let _ = remove_dns(&store, &config.service_key);
        // SAFETY: `kCFRunLoopCommonModes` 为 CoreFoundation 提供的不可变全局常量。
        run_loop.remove_source(&source, unsafe { kCFRunLoopCommonModes });
        let _ = ready.send(Err(io::Error::other("创建系统 DNS 停止唤醒源失败")));
        return;
    };
    if ready.send(Ok(wakeup.clone())).is_err() {
        let _ = remove_dns(&store, &config.service_key);
        // SAFETY: `kCFRunLoopCommonModes` 为 CoreFoundation 提供的不可变全局常量。
        run_loop.remove_source(&wakeup.source, unsafe { kCFRunLoopCommonModes });
        // SAFETY: `kCFRunLoopCommonModes` 为 CoreFoundation 提供的不可变全局常量。
        run_loop.remove_source(&source, unsafe { kCFRunLoopCommonModes });
        return;
    }
    loop {
        if handle_command(&commands, &store, &config.service_key) {
            break;
        }
        let run_result = run_current_thread_for_result(Duration::from_secs(60));
        if handle_command(&commands, &store, &config.service_key) {
            break;
        }
        // 超时返回且未收到退出指令时执行一次只读幂等对账，兜底 configd 异常重启。
        if run_result == CFRunLoopRunResult::TimedOut
            && let Err(error) = write_dns(&store, &config, &interface_name)
        {
            on_error(error);
        }
    }
    // SAFETY: `kCFRunLoopCommonModes` 为 CoreFoundation 提供的不可变全局常量。
    run_loop.remove_source(&wakeup.source, unsafe { kCFRunLoopCommonModes });
    // SAFETY: `kCFRunLoopCommonModes` 为 CoreFoundation 提供的不可变全局常量。
    run_loop.remove_source(&source, unsafe { kCFRunLoopCommonModes });
}

fn handle_command(commands: &Receiver<Command>, store: &SCDynamicStore, service_key: &str) -> bool {
    match commands.try_recv() {
        Ok(Command::Restore(result_sender)) => {
            let result = remove_dns(store, service_key);
            let done = result.is_ok();
            let _ = result_sender.send(result);
            done
        }
        Err(TryRecvError::Disconnected) => {
            let _ = remove_dns(store, service_key);
            true
        }
        Err(TryRecvError::Empty) => false,
    }
}

fn notification_keys(service_key: &str) -> (CFArray<CFString>, CFArray<CFString>) {
    let keys = CFArray::from_CFTypes(&[CFString::new(service_key)]);
    let patterns = CFArray::from_CFTypes(&[
        CFString::new("^State:/Network/Service/[^/]+/DNS$"),
        CFString::new("^Setup:/Network/Service/[^/]+/DNS$"),
    ]);
    (keys, patterns)
}

fn reapply_dns(
    store: SCDynamicStore,
    _changed_keys: CFArray<CFString>,
    context: &mut WatchContext,
) {
    if let Err(error) = write_dns_values(
        &store,
        &context.service_key,
        &context.interface_name,
        context.interface_index,
        context.ipv4_dns,
        context.ipv6_dns,
    ) {
        (context.on_error)(error);
    }
}

fn write_dns(
    store: &SCDynamicStore,
    config: &MacosSystemDnsConfig,
    interface_name: &CStr,
) -> io::Result<()> {
    write_dns_values(
        store,
        &config.service_key,
        interface_name,
        config.interface_index,
        config.ipv4_dns,
        config.ipv6_dns,
    )
}

fn build_dns_dictionary(
    ipv4_dns: Ipv4Addr,
    ipv6_dns: Option<Ipv6Addr>,
) -> CFDictionary<CFString, CFType> {
    let mut servers = vec![CFString::new(&ipv4_dns.to_string())];
    if let Some(ipv6) = ipv6_dns {
        servers.push(CFString::new(&ipv6.to_string()));
    }
    let values: [(CFString, CFType); 3] = [
        (
            CFString::new("ServerAddresses"),
            CFArray::from_CFTypes(&servers).into_CFType(),
        ),
        (
            CFString::new("SupplementalMatchDomains"),
            CFArray::from_CFTypes(&[CFString::new("")]).into_CFType(),
        ),
        (
            CFString::new("SupplementalMatchOrders"),
            CFArray::from_CFTypes(&[CFNumber::from(0)]).into_CFType(),
        ),
    ];
    CFDictionary::from_CFType_pairs(&values)
}

fn write_dns_values(
    store: &SCDynamicStore,
    service_key: &str,
    interface_name: &CStr,
    interface_index: u32,
    ipv4_dns: Ipv4Addr,
    ipv6_dns: Option<Ipv6Addr>,
) -> io::Result<()> {
    // SAFETY: `interface_name` 为预校验的 NUL 结尾 C 字符串。
    if unsafe { libc::if_nametoindex(interface_name.as_ptr()) } != interface_index {
        return Err(io::Error::other("macOS 网络接口索引已变化"));
    }
    let dictionary = build_dns_dictionary(ipv4_dns, ipv6_dns);
    let key = CFString::new(service_key);
    // 先读取当前值并与目标字典做 CFEqual 等价比较，消除自写入触发的 configd 通知循环。
    if let Some(existing) = store.get(key.clone())
        // SAFETY: `existing` 与 `dictionary` 均为有效的 CoreFoundation 对象引用。
        && unsafe { CFEqual(existing.as_CFTypeRef(), dictionary.as_CFTypeRef()) != 0 }
    {
        return Ok(());
    }
    // SAFETY: `store`、`key`、`dictionary` 均为有效的 CoreFoundation 对象引用且在调用期间存活。
    let updated = unsafe {
        system_configuration::sys::dynamic_store::SCDynamicStoreSetValue(
            store.as_concrete_TypeRef(),
            key.as_concrete_TypeRef(),
            dictionary.as_CFTypeRef(),
        )
    };
    if updated != 0 {
        Ok(())
    } else {
        // SAFETY: `SCError` 为无参函数，读取最近一次 SystemConfiguration 错误码。
        let code = unsafe { sc_error() };
        Err(io::Error::other(format!(
            "写入系统 DNS 失败（SystemConfiguration 错误码：{code}）"
        )))
    }
}

fn remove_dns(store: &SCDynamicStore, service_key: &str) -> io::Result<()> {
    let key = CFString::new(service_key);
    if store.get(key.clone()).is_none() || store.remove(key) {
        Ok(())
    } else {
        Err(io::Error::other("恢复系统 DNS 配置失败"))
    }
}

/// 清理 macOS DNS 缓存。
pub fn flush_cache() -> io::Result<()> {
    let commands = [
        ("/usr/bin/dscacheutil", vec!["-flushcache"]),
        ("/usr/bin/killall", vec!["-HUP", "mDNSResponder"]),
    ];
    let mut failures = Vec::new();
    for (program, arguments) in commands {
        match std::process::Command::new(program).args(arguments).status() {
            Ok(status) if status.success() => {}
            Ok(status) => failures.push(format!("{program} 退出状态 {status}")),
            Err(error) => failures.push(format!("启动 {program} 失败：{error}")),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "清理系统 DNS 缓存失败：{}",
            failures.join("；")
        )))
    }
}

#[cfg(test)]
#[path = "macos_test.rs"]
mod tests;
