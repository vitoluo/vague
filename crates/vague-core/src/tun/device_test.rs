use super::{WriteProgress, packet_read_progress, packet_write_progress};
use crate::tun::cancelled_error;
use std::io;

#[test]
fn read_progress_handles_retry_packet_eof_oversize_and_fatal_errors() {
    assert!(
        packet_read_progress(Err(io::ErrorKind::WouldBlock.into()), 8)
            .unwrap()
            .is_none()
    );
    assert!(
        packet_read_progress(Err(io::ErrorKind::Interrupted.into()), 8)
            .unwrap()
            .is_none()
    );
    assert_eq!(packet_read_progress(Ok(8), 8).unwrap(), Some(8));
    assert_eq!(
        packet_read_progress(Ok(0), 8).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        packet_read_progress(Ok(9), 8).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        packet_read_progress(Err(io::ErrorKind::NotConnected.into()), 8)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn write_progress_handles_complete_partial_retry_and_fatal_errors() {
    assert!(matches!(
        packet_write_progress(Ok(8), 8).unwrap(),
        WriteProgress::Complete
    ));
    assert_eq!(
        packet_write_progress(Ok(7), 8).unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
    assert!(matches!(
        packet_write_progress(Err(io::ErrorKind::WouldBlock.into()), 8).unwrap(),
        WriteProgress::RetryAfterWait
    ));
    assert!(matches!(
        packet_write_progress(Err(io::ErrorKind::Interrupted.into()), 8).unwrap(),
        WriteProgress::RetryImmediately
    ));
    assert_eq!(
        packet_write_progress(Err(io::ErrorKind::NotConnected.into()), 8)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn cancellation_reports_interrupted() {
    assert_eq!(cancelled_error().kind(), io::ErrorKind::Interrupted);
}
