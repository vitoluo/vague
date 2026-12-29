use super::*;
use dnsbox::{Class, Flags, MessageBuilder, NameBuf, Rtype};
use std::str::FromStr;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

impl TcpDnsClassifier {
    fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.probe != TcpDnsProbe::NeedMore {
            return;
        }
        self.buffered.extend_from_slice(bytes);
        self.evaluate_buffered();
    }
}

fn request_wire(id: u16, qname: &str) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_rd(true));
    let name = NameBuf::from_str(qname).unwrap();
    builder.push_question(&name, Rtype::A, Class::IN).unwrap();
    builder.finish()
}

fn tcp_frame(request: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(request.len() + 2);
    frame.extend_from_slice(&(request.len() as u16).to_be_bytes());
    frame.extend_from_slice(request);
    frame
}

#[test]
fn udp_dns_detection_uses_datagram_contents_and_requires_a_complete_message() {
    let valid = request_wire(0x5201, "udp.example.");
    assert!(is_dns_datagram(&valid));

    let mut incomplete = valid.clone();
    incomplete.truncate(12);
    assert!(!is_dns_datagram(&incomplete));

    let mut malformed = valid;
    malformed[4..6].copy_from_slice(&2_u16.to_be_bytes());
    assert!(!is_dns_datagram(&malformed));
}

#[tokio::test]
async fn tcp_classifier_reads_a_split_prefix_and_message_until_dns_is_validated() {
    let request = request_wire(0x5202, "split.example.");
    let frame = tcp_frame(&request);
    let (mut client, mut server) = duplex(256);
    let mut classifier = TcpDnsClassifier::new();
    let read = async {
        loop {
            let probe = classifier.read_next(&mut server).await?;
            if probe != TcpDnsProbe::NeedMore {
                return Ok::<_, io::Error>(probe);
            }
        }
    };
    let write = async {
        for segment in [
            &frame[..1],
            &frame[1..2],
            &frame[2..7],
            &frame[7..14],
            &frame[14..frame.len() - 3],
            &frame[frame.len() - 3..],
        ] {
            client.write_all(segment).await?;
            tokio::task::yield_now().await;
        }
        Ok::<_, io::Error>(())
    };
    let (probe, write_result) = tokio::join!(read, write);
    write_result.unwrap();
    assert_eq!(probe.unwrap(), TcpDnsProbe::Dns);
    let session = classifier.into_dns_session().unwrap();
    assert_eq!(session.first_payload, request);
}

#[tokio::test]
async fn non_dns_prefix_is_replayed_without_losing_unread_bytes() {
    let stream_bytes = [0, 5, b'G', b'E', b'T', b' ', b'/', b'x', b'y'];
    let (mut client, mut server) = duplex(64);
    client.write_all(&stream_bytes).await.unwrap();
    let mut classifier = TcpDnsClassifier::new();

    assert_eq!(
        classifier.read_next(&mut server).await.unwrap(),
        TcpDnsProbe::NotDns
    );
    let consumed = classifier.into_buffered();
    assert_eq!(consumed, stream_bytes[..2]);

    let mut replayed = consumed;
    let mut unread = vec![0; stream_bytes.len() - replayed.len()];
    server.read_exact(&mut unread).await.unwrap();
    replayed.extend_from_slice(&unread);
    assert_eq!(replayed, stream_bytes);
}

#[tokio::test(start_paused = true)]
async fn dns_tcp_first_frame_deadline_starts_at_the_first_prefix_byte() {
    let frame = tcp_frame(&request_wire(0x5203, "deadline.example."));
    let mut classifier = TcpDnsClassifier::new();
    classifier.push(&frame[..14]);
    assert_eq!(classifier.probe(), TcpDnsProbe::NeedMore);
    assert!(classifier.candidate);

    tokio::time::advance(DNS_TCP_FRAME_BUDGET).await;
    let (_client, mut server) = duplex(64);
    let error = classifier.read_next(&mut server).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
