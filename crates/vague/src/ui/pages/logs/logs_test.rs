use super::state::*;
use crate::clash::api::LogLine;

#[test]
fn log_level_filter_and_query_work() {
    let mut state = LogsViewState::default();
    assert!(state.append_line(LogLine {
        time: "10:00:00".to_string(),
        level: "debug".to_string(),
        message: "hidden debug".to_string(),
    }));
    assert!(state.append_line(LogLine {
        time: "10:00:01".to_string(),
        level: "info".to_string(),
        message: "hello world".to_string(),
    }));
    assert!(state.append_line(LogLine {
        time: "10:00:02".to_string(),
        level: "error".to_string(),
        message: "boom error".to_string(),
    }));

    assert_eq!(state.visible_records().len(), 2);
    state.set_query("BOOM".to_string());
    assert_eq!(state.visible_records().len(), 1);
    state.selected_tab = LogTab::Info;
    assert_eq!(state.visible_records().len(), 0);
}
