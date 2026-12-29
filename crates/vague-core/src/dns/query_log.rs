use std::{net::SocketAddr, time::Duration};

use anyhow::Result;
use dnsbox::{Message as WireMessage, Rtype};

use super::query::DnsResponse;
use crate::flow_log;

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ResponseLogMeta {
    rcode: String,
    ancount: u16,
    answers: String,
}

impl ResponseLogMeta {
    pub(super) fn from_message(response: &WireMessage<'_>) -> Option<Self> {
        let rcode = response.effective_rcode().map_or_else(
            |_| response.flags().rcode().to_string(),
            |rcode| rcode.to_string(),
        );
        let mut answers = Vec::with_capacity(response.header().ancount as usize);
        for answer in response.answers() {
            answers.push(answer.ok()?.to_string());
        }
        Some(Self {
            rcode,
            ancount: response.header().ancount,
            answers: escape_answers(answers),
        })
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

fn extract_question_meta(request: &WireMessage<'_>) -> (String, String, String, u8, u16) {
    let question = request
        .questions()
        .next()
        .and_then(std::result::Result::ok);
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

fn question_meta(request: Option<&WireMessage<'_>>) -> (String, String, String, u8, u16) {
    match request {
        Some(request) => extract_question_meta(request),
        None => (
            "未知".to_owned(),
            "未知".to_owned(),
            "未知".to_owned(),
            0,
            0,
        ),
    }
}

#[cfg(test)]
pub(super) fn format_dns_result_log(
    flow_id: Option<u64>,
    request: &WireMessage<'_>,
    response_wire: &[u8],
    source: DnsResponseSource,
    latency: Duration,
) -> Option<String> {
    let response = WireMessage::parse_validated(response_wire).ok()?;
    let meta = ResponseLogMeta::from_message(&response)?;
    Some(format_dns_result_log_with_meta(
        flow_id, request, &meta, source, latency,
    ))
}

fn format_dns_result_log_with_meta(
    flow_id: Option<u64>,
    request: &WireMessage<'_>,
    meta: &ResponseLogMeta,
    source: DnsResponseSource,
    latency: Duration,
) -> String {
    let (qname, qtype, qclass, edns_version, udp_payload_size) = extract_question_meta(request);
    let flow_id = flow_log::flow_id_label(flow_id);

    format!(
        "DNS查询结果 flow_id={flow_id} status=ok qname={qname} qtype={qtype} qclass={qclass} rcode={} ancount={} edns_version={edns_version} udp_payload_size={udp_payload_size} server={} latency_ms={} answers=\"{}\"",
        meta.rcode,
        meta.ancount,
        source.server(),
        latency.as_millis(),
        meta.answers,
    )
}

pub(super) fn log_wire_outcome(
    flow_id: Option<u64>,
    request: Option<&WireMessage<'_>>,
    latency: Duration,
    result: &Result<DnsResponse>,
) {
    let fid = flow_log::flow_id_label(flow_id);
    match result {
        Ok(response) => {
            if let Some(request) = request
                && let Some(meta) = response.log_meta().cloned().or_else(|| {
                    WireMessage::parse_validated(response.log_wire())
                        .ok()
                        .and_then(|msg| ResponseLogMeta::from_message(&msg))
                })
            {
                let msg = format_dns_result_log_with_meta(
                    flow_id,
                    request,
                    &meta,
                    response.source(),
                    response.latency(),
                );
                crate::log::debug(format_args!("{msg}"));
            }
        }
        Err(error) => {
            let (qname, qtype, qclass, edns_ver, udp_sz) = question_meta(request);
            let ms = latency.as_millis();
            if flow_log::is_anyhow_timeout(error) {
                crate::log::warning(format_args!(
                    "DNS查询结果 flow_id={fid} status=timeout qname={qname} qtype={qtype} qclass={qclass} edns_version={edns_ver} udp_payload_size={udp_sz} latency_ms={ms} error=\"{error}\""
                ));
            } else {
                crate::log::error(format_args!(
                    "DNS查询结果 flow_id={fid} status=err qname={qname} qtype={qtype} qclass={qclass} edns_version={edns_ver} udp_payload_size={udp_sz} latency_ms={ms} error=\"{error}\""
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
            let meta = response.log_meta().cloned().or_else(|| {
                WireMessage::parse_validated(response.log_wire())
                    .ok()
                    .and_then(|msg| ResponseLogMeta::from_message(&msg))
            });
            let (rcode, ancount, answers) = meta.map_or_else(
                || ("未知".to_owned(), 0, String::new()),
                |m| (m.rcode, m.ancount, m.answers),
            );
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
