use std::{net::SocketAddr, time::Duration};

use anyhow::Result;
use dnsbox::{Message as WireMessage, Rtype};

use super::query::DnsResponse;
use crate::{flow_log, tun_flow::TunSessionId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DnsResponseSource {
    Upstream(SocketAddr),
    Cache,
    Local,
}

impl DnsResponseSource {
    pub(super) fn server(self) -> String {
        match self {
            Self::Upstream(server) => server.to_string(),
            Self::Cache => "缓存".to_owned(),
            Self::Local => "本地".to_owned(),
        }
    }
}

fn escape_answers(answers: Vec<String>) -> String {
    answers
        .join("; ")
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn format_response_details(response_wire: &[u8]) -> Option<(String, u16, String)> {
    let response = WireMessage::parse_validated(response_wire).ok()?;
    let rcode = response
        .effective_rcode()
        .map(|rcode| rcode.to_string())
        .unwrap_or_else(|_| response.flags().rcode().to_string());
    let mut answers = Vec::with_capacity(response.header().ancount as usize);
    for answer in response.answers() {
        answers.push(answer.ok()?.to_string());
    }
    Some((rcode, response.header().ancount, escape_answers(answers)))
}

fn question_meta(request_wire: &[u8]) -> (String, String, String, u8, u16) {
    let Ok(request) = WireMessage::parse_validated(request_wire) else {
        return (
            "未知".to_owned(),
            "未知".to_owned(),
            "未知".to_owned(),
            0,
            0,
        );
    };
    let question = request
        .questions()
        .next()
        .and_then(|question| question.ok());
    let (qname, qtype, qclass) = question.map_or_else(
        || ("无".to_owned(), "无".to_owned(), "无".to_owned()),
        |question| {
            (
                question.name().to_string().trim_end_matches('.').to_owned(),
                question.qtype().to_string(),
                question.qclass().to_string(),
            )
        },
    );
    let edns = request.edns().ok().flatten();
    (
        qname,
        qtype,
        qclass,
        edns.map_or(0, |edns| edns.version()),
        edns.map_or(0, |edns| edns.udp_payload_size()),
    )
}

#[cfg(test)]
pub(super) fn format_dns_result_log(
    session: Option<TunSessionId>,
    request: &WireMessage<'_>,
    response_wire: &[u8],
    source: DnsResponseSource,
    latency: Duration,
) -> Option<String> {
    format_dns_result_log_with_flow(None, session, request, response_wire, source, latency)
}

fn format_dns_result_log_with_flow(
    flow_id: Option<u64>,
    session: Option<TunSessionId>,
    request: &WireMessage<'_>,
    response_wire: &[u8],
    source: DnsResponseSource,
    latency: Duration,
) -> Option<String> {
    let (rcode, ancount, answers) = format_response_details(response_wire)?;
    let question = request
        .questions()
        .next()
        .and_then(|question| question.ok());
    let (qname, qtype, qclass) = question.map_or_else(
        || ("无".to_owned(), "无".to_owned(), "无".to_owned()),
        |question| {
            (
                question.name().to_string().trim_end_matches('.').to_owned(),
                question.qtype().to_string(),
                question.qclass().to_string(),
            )
        },
    );
    let edns = request.edns().ok().flatten();
    let flow_id = flow_log::flow_id_label(flow_id.or_else(|| session.map(TunSessionId::get)));
    let session = session.map_or_else(|| "无".to_owned(), |session| session.to_string());

    Some(format!(
        "DNS查询结果 flow_id={flow_id} status=ok session={session} qname={qname} qtype={qtype} qclass={qclass} rcode={rcode} ancount={ancount} edns_version={} udp_payload_size={} server={} latency_ms={} answers=\"{answers}\"",
        edns.map_or(0, |edns| edns.version()),
        edns.map_or(0, |edns| edns.udp_payload_size()),
        source.server(),
        latency.as_millis(),
    ))
}

pub(super) fn log_wire_outcome(
    flow_id: Option<u64>,
    session: Option<TunSessionId>,
    request_wire: &[u8],
    latency: Duration,
    result: &Result<DnsResponse>,
) {
    let fid = flow_log::flow_id_label(flow_id.or_else(|| session.map(TunSessionId::get)));
    let session_label = session.map_or_else(|| "无".to_owned(), |s| s.to_string());
    match result {
        Ok(response) => {
            if let Ok(request) = WireMessage::parse_validated(request_wire)
                && let Some(msg) = format_dns_result_log_with_flow(
                    flow_id,
                    session,
                    &request,
                    response.log_wire(),
                    response.source(),
                    response.latency(),
                )
            {
                crate::log::debug(format_args!("{msg}"));
            }
        }
        Err(error) => {
            let (qname, qtype, qclass, edns_ver, udp_sz) = question_meta(request_wire);
            let ms = latency.as_millis();
            if flow_log::is_anyhow_timeout(error) {
                crate::log::warning(format_args!(
                    "DNS查询结果 flow_id={fid} status=timeout session={session_label} qname={qname} qtype={qtype} qclass={qclass} edns_version={edns_ver} udp_payload_size={udp_sz} latency_ms={ms} error=\"{error}\""
                ));
            } else {
                crate::log::error(format_args!(
                    "DNS查询结果 flow_id={fid} status=err session={session_label} qname={qname} qtype={qtype} qclass={qclass} edns_version={edns_ver} udp_payload_size={udp_sz} latency_ms={ms} error=\"{error}\""
                ));
            }
        }
    }
}

pub(super) fn log_mode_outcome(
    flow_id: Option<u64>,
    qname: &str,
    qtype: u16,
    latency: Duration,
    result: &Result<DnsResponse>,
) {
    let fid = flow_log::flow_id_label(flow_id);
    let qname = qname.trim_end_matches('.');
    let qtype_name = Rtype::new(qtype).to_string();
    match result {
        Ok(response) => {
            let (rcode, ancount, answers) = format_response_details(response.log_wire())
                .unwrap_or_else(|| ("未知".to_owned(), 0, String::new()));
            crate::log::debug(format_args!(
                "DNS查询结果 flow_id={fid} status=ok qname={qname} qtype={qtype_name} rcode={rcode} ancount={ancount} server={} latency_ms={} answers=\"{answers}\"",
                response.source().server(),
                response.latency().as_millis(),
            ));
        }
        Err(error) => {
            let ms = latency.as_millis();
            if flow_log::is_anyhow_timeout(error) {
                crate::log::warning(format_args!(
                    "DNS查询结果 flow_id={fid} status=timeout qname={qname} qtype={qtype_name} latency_ms={ms} error=\"{error}\""
                ));
            } else {
                crate::log::error(format_args!(
                    "DNS查询结果 flow_id={fid} status=err qname={qname} qtype={qtype_name} latency_ms={ms} error=\"{error}\""
                ));
            }
        }
    }
}
