use super::{CoreState, core_state_sender};

#[test]
fn core_state_watch_delivers_lifecycle_states() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let sender = core_state_sender();
    let mut receiver = sender.subscribe();

    sender.send_replace(CoreState {
        running: true,
        generation: 1,
        config_version: 1,
    });
    assert!(receiver.has_changed().expect("核心运行状态通道不应关闭"));
    assert_eq!(
        *receiver.borrow_and_update(),
        CoreState {
            running: true,
            generation: 1,
            config_version: 1,
        }
    );

    sender.send_replace(CoreState {
        running: false,
        generation: 2,
        config_version: 0,
    });
    assert!(receiver.has_changed().expect("核心运行状态通道不应关闭"));
    assert_eq!(
        *receiver.borrow_and_update(),
        CoreState {
            running: false,
            generation: 2,
            config_version: 0,
        }
    );
    sender.send_replace(CoreState::default());
}

#[test]
fn same_process_configuration_revision_is_distinct_from_lifecycle() {
    let ready = CoreState {
        running: true,
        generation: 9,
        config_version: 3,
    };
    let updated = CoreState {
        config_version: 4,
        ..ready
    };

    assert_ne!(ready, updated);
    assert!(ready.same_lifecycle(updated));
    assert_eq!(ready.revision(), (9, 3));
    assert_eq!(updated.revision(), (9, 4));
}
