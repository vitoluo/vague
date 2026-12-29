use std::path::PathBuf;

use crate::ui::bridge;
use crate::ui::pages::config::actions::{begin_operation, finish_operation_state};
use crate::ui::pages::config::new_state;

#[test]
fn operation_state_is_single_flight_and_resets_busy() {
    let state = new_state(PathBuf::from("."));
    assert!(begin_operation(&state));
    assert!(!begin_operation(&state));
    assert!(bridge::lock_unpoisoned(&state).busy);

    finish_operation_state(&state);
    assert!(!bridge::lock_unpoisoned(&state).busy);
}
