use super::*;
use std::sync::Barrier;

fn config() -> MacosSystemDnsConfig {
    MacosSystemDnsConfig {
        store_name: "test-store".to_owned(),
        service_key: "State:/Network/Service/test/DNS".to_owned(),
        interface_name: "lo0".to_owned(),
        interface_index: 1,
        ipv4_dns: Ipv4Addr::new(192, 0, 2, 1),
        ipv6_dns: "2001:db8::1".parse().unwrap(),
    }
}

#[test]
fn accepts_parameterized_dns_service() {
    assert!(validate_config(&config()).is_ok());
}

#[test]
fn rejects_missing_store_key_or_interface() {
    let mut invalid = config();
    invalid.store_name.clear();
    assert!(validate_config(&invalid).is_err());

    let mut invalid = config();
    invalid.service_key.clear();
    assert!(validate_config(&invalid).is_err());

    let mut invalid = config();
    invalid.interface_index = 0;
    assert!(validate_config(&invalid).is_err());
}

#[test]
fn rejects_interface_name_with_nul() {
    let mut invalid = config();
    invalid.interface_name = "lo0\0trailing".to_owned();

    let error = validate_config(&invalid).expect_err("含 NUL 的接口名称应被立即拒绝");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn wake_before_run_loop_wait_is_not_lost() {
    let (wakeup_sender, wakeup_receiver) = mpsc::sync_channel(1);
    let (command_sender, command_receiver) = mpsc::channel();
    let (done_sender, done_receiver) = mpsc::sync_channel(1);
    let in_window = std::sync::Arc::new(Barrier::new(2));
    let continue_to_wait = std::sync::Arc::new(Barrier::new(2));
    let worker_in_window = in_window.clone();
    let worker_continue = continue_to_wait.clone();

    let worker = thread::spawn(move || {
        let run_loop = CFRunLoop::get_current();
        let wakeup = RunLoopWakeup::new(run_loop.clone()).expect("创建测试唤醒源失败");
        wakeup_sender.send(wakeup.clone()).unwrap();

        assert!(matches!(
            command_receiver.try_recv(),
            Err(TryRecvError::Empty)
        ));
        worker_in_window.wait();
        worker_continue.wait();

        run_current_thread_for(Duration::from_secs(4));
        let received = command_receiver.try_recv().is_ok();
        let _ = done_sender.send(received);
        run_loop.remove_source(&wakeup.source, unsafe { kCFRunLoopCommonModes });
    });

    let wakeup = wakeup_receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("测试线程未及时建立唤醒源");
    in_window.wait();
    command_sender.send(()).unwrap();
    wakeup.wake();
    continue_to_wait.wait();

    let received = match done_receiver.recv_timeout(Duration::from_secs(2)) {
        Ok(received) => received,
        Err(error) => {
            wakeup.run_loop.stop();
            wakeup.wake();
            if done_receiver.recv_timeout(Duration::from_secs(2)).is_ok() {
                worker.join().expect("测试线程异常退出");
            }
            panic!("RunLoop 未及时处理停止唤醒：{error}");
        }
    };
    worker.join().expect("测试线程异常退出");
    assert!(received, "停止命令未在唤醒后被读取");
}

#[test]
fn build_dns_dictionary_matches_with_cf_equal() {
    let ipv4 = Ipv4Addr::new(198, 18, 0, 2);
    let ipv6: Ipv6Addr = "fd00::2".parse().unwrap();
    let first = build_dns_dictionary(ipv4, ipv6);
    let second = build_dns_dictionary(ipv4, ipv6);
    let different = build_dns_dictionary(Ipv4Addr::new(198, 18, 0, 3), ipv6);

    assert_ne!(
        unsafe { CFEqual(first.as_CFTypeRef(), second.as_CFTypeRef()) },
        0
    );
    assert_eq!(
        unsafe { CFEqual(first.as_CFTypeRef(), different.as_CFTypeRef()) },
        0
    );
}

#[test]
fn notification_keys_are_narrowed_to_service_key_and_dns_patterns() {
    let (keys, patterns) = notification_keys("State:/Network/Service/com.vito.vague.utun0/DNS");
    let key_strings: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
    let pattern_strings: Vec<String> = patterns.iter().map(|pattern| pattern.to_string()).collect();

    assert_eq!(
        key_strings,
        vec!["State:/Network/Service/com.vito.vague.utun0/DNS"]
    );
    assert_eq!(
        pattern_strings,
        vec![
            "^State:/Network/Service/[^/]+/DNS$",
            "^Setup:/Network/Service/[^/]+/DNS$",
        ]
    );
}
