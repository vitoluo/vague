use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vague_core::ProxyListenerConfig;
use vague_core::inbound::HttpProxyServer;
use vague_core::probe::ProbeTarget;
use vague_core::routing::{RoutingMode, RoutingPaths};

use super::support::{MockSsServer, build_pipeline, read_connect_status, temp_dir};

#[tokio::test]
async fn http_connect_and_plain_http_refused_direct_replay_via_probe_proxy_on_first_request() {
    let dir = temp_dir("replay_refused_e2e");
    let paths = RoutingPaths::from_data_dir(&dir);
    std::fs::write(
        &paths.probe_config_yaml,
        "enabled: true\nprobe_proxy: GroupA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: false\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n",
    )
    .unwrap();
    let mock_ss = MockSsServer::start().await;
    let mut hosts = HashMap::new();
    hosts.insert("replay-connect.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    hosts.insert("replay-http.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let pipeline = build_pipeline(
        &dir,
        "rules:\n  - MATCH,DIRECT\n",
        RoutingMode::Rule,
        mock_ss.endpoint,
        hosts,
    );
    pipeline.set_probe_group(Some("GroupA".to_owned()));
    let mut verified_rx = pipeline.subscribe_verified_probes();
    let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut server = HttpProxyServer::start(
        ProxyListenerConfig::new(false, "127.0.0.1", port),
        pipeline.clone(),
    )
    .await
    .unwrap();
    let proxy_addr = server.local_addrs()[0];

    let closed_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(
        format!(
            "CONNECT replay-connect.test:{closed_port} HTTP/1.1\r\nHost: replay-connect.test:{closed_port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    assert!(read_connect_status(&mut c1).await.unwrap().starts_with("HTTP/1.1 200"));
    c1.write_all(b"hi\n").await.unwrap();
    let mut reply = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), c1.read(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&reply[..n]).contains(&format!(
        "ss-tcp:GroupA:replay-connect.test:{closed_port}"
    )));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), verified_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .target,
        ProbeTarget::Domain("replay-connect.test".to_owned())
    );
    drop(c1);

    // 明文 HTTP 首次直连被拒 -> 同流切 ProbeProxy 成功。
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(
        b"GET http://replay-http.test/first HTTP/1.1\r\nHost: replay-http.test\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp = Vec::new();
    c2.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("ss-tcp:GroupA:replay-http.test:80"));

    server.stop_and_wait().await;
    pipeline.shutdown().await;
    mock_ss.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_four_direct_ttfb_timeouts_all_replay_successfully() {
    let dir = temp_dir("replay_concurrent_4");
    let paths = RoutingPaths::from_data_dir(&dir);
    std::fs::write(
        &paths.probe_config_yaml,
        "enabled: true\nprobe_proxy: GroupA\nconnect_timeout_seconds: 1\nlow_speed:\n  enabled: false\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n",
    )
    .unwrap();
    let mock_ss = MockSsServer::start().await;
    let mut hosts = HashMap::new();
    hosts.insert("hang4.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let pipeline = build_pipeline(
        &dir,
        "rules:\n  - MATCH,DIRECT\n",
        RoutingMode::Rule,
        mock_ss.endpoint,
        hosts,
    );
    pipeline.set_probe_group(Some("GroupA".to_owned()));
    let listen_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut server = HttpProxyServer::start(
        ProxyListenerConfig::new(false, "127.0.0.1", listen_port),
        pipeline.clone(),
    )
    .await
    .unwrap();
    let proxy_addr = server.local_addrs()[0];

    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let hang_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = hang_listener.accept().await {
            held.push(sock);
        }
    });

    let mut tasks = Vec::new();
    for idx in 0..4 {
        tasks.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(
                    format!(
                        "CONNECT hang4.test:{hang_port} HTTP/1.1\r\nHost: hang4.test:{hang_port}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            assert!(read_connect_status(&mut client).await.unwrap().starts_with("HTTP/1.1 200"));
            client.write_all(format!("req-{idx}\n").as_bytes()).await.unwrap();
            let mut buf = [0_u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let body = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(body.contains(&format!("ss-tcp:GroupA:hang4.test:{hang_port}")), "got: {body}");
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    hang_task.abort();
    server.stop_and_wait().await;
    pipeline.shutdown().await;
    mock_ss.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
