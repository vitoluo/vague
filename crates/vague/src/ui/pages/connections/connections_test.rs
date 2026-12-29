use super::projection::cycle_sort;
use super::state::*;

#[test]
fn cycle_sort_transitions_desc_asc_none() {
    let s0 = SortState::default();
    let s1 = cycle_sort(s0, SortColumn::Download);
    assert_eq!(s1.column, Some(SortColumn::Download));
    assert_eq!(s1.direction, SortDirection::Desc);

    let s2 = cycle_sort(s1, SortColumn::Download);
    assert_eq!(s2.column, Some(SortColumn::Download));
    assert_eq!(s2.direction, SortDirection::Asc);

    let s3 = cycle_sort(s2, SortColumn::Download);
    assert_eq!(s3, SortState::default());
}

#[test]
fn remove_history_local_closes_matching_detail() {
    let state = std::sync::Arc::new(std::sync::Mutex::new(ConnectionsViewState::default()));
    let snapshot = vague_ipc::ConnectionSnapshot {
        id: 7,
        inbound_type: vague_ipc::InboundType::Http,
        network: vague_ipc::NetworkType::Tcp,
        host: "example.com".to_string(),
        destination_ip: None,
        destination_port: 443,
        source_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        source_port: 12345,
        process_name: None,
        process_path: None,
        rule_type: "DOMAIN".to_string(),
        rule_payload: "example.com".to_string(),
        outbound: "DIRECT".to_string(),
        upload_bytes: 10,
        download_bytes: 20,
        upload_rate: 1,
        download_rate: 2,
        start_time: "2026-12-23T10:00:00Z".to_string(),
    };
    {
        let mut view = lock_state(&state);
        view.closed.push_front(ClosedConnection {
            history_id: 42,
            record: std::sync::Arc::new(snapshot),
        });
    }
    assert!(remove_history_local(&state, "history-42"));
    let view = lock_state(&state);
    assert!(view.closed.is_empty());
}
