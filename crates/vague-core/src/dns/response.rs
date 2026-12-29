use std::{collections::HashSet, net::IpAddr, str::FromStr, time::Duration};

use anyhow::{Result, anyhow, bail};
use dnsbox::edns::Opt;
use dnsbox::{
    Class, Flags, Message, MessageBuilder, NameBuf, Rcode, Rtype, Section,
    rdata::{A, Aaaa, RData, Rrsig},
};

use super::{FakeIpManager, RecordType};

const FAKE_TTL: u32 = 60;
pub(super) const EDNS_OPT_RTYPE: u16 = 41;
pub(super) const TSIG_RTYPE: u16 = 250;

pub(super) fn has_additional_rtype(message: &Message<'_>, rtype: u16) -> Result<bool> {
    for record in message.additional() {
        if record?.rtype().get() == rtype {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RrsetKey {
    section: Section,
    owner: String,
    rtype: u16,
}

pub(crate) fn normalize_qname(qname: &str) -> Result<String> {
    if qname == "." {
        return Ok(".".to_owned());
    }
    if !qname.is_ascii() || qname.is_empty() || qname.ends_with("..") {
        bail!("DNS域名无效");
    }

    let bare = qname.strip_suffix('.').unwrap_or(qname);
    if bare.is_empty() {
        bail!("DNS域名无效");
    }
    let normalized = format!("{}.", bare.to_ascii_lowercase());
    NameBuf::from_str(&normalized).map_err(|_| anyhow!("DNS域名无效"))?;
    Ok(normalized)
}

pub(crate) fn local_nodata(qname: &str, qtype: u16) -> Result<Vec<u8>> {
    let name = NameBuf::from_str(&normalize_qname(qname)?)?;
    let mut builder = MessageBuilder::new_vec();
    builder.set_flags(Flags::default().with_qr(true));
    builder.push_question(&name, Rtype::new(qtype), Class::IN)?;
    Ok(builder.finish())
}

pub(crate) fn local_nodata_for_request(request: &Message<'_>) -> Result<Vec<u8>> {
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(request.id());
    builder.set_flags(Flags::default().with_qr(true));
    for question in request.questions() {
        builder.copy_question(&question?)?;
    }
    if request.edns()?.is_some() {
        let root = NameBuf::from_str(".")?;
        builder.push_additional(&root, Class::new(1232), 0, &Opt::EMPTY)?;
    }
    Ok(builder.finish())
}

#[cfg(test)]
fn validate_parsed_response(
    message: &Message<'_>,
    qname: &str,
    qtype: u16,
    reject_truncated: bool,
) -> Result<()> {
    let expected_name = normalize_qname(qname)?;
    let empty_error_response =
        message.flags().rcode() != Rcode::NOERROR && message.header().qdcount == 0;
    if !message.flags().qr()
        || message.flags().opcode() != dnsbox::Opcode::QUERY
        || (reject_truncated && message.flags().tc())
        || (!empty_error_response && message.header().qdcount != 1)
    {
        bail!("DNS响应头无效");
    }
    if empty_error_response {
        return Ok(());
    }

    let question = message
        .questions()
        .next()
        .ok_or_else(|| anyhow!("DNS请求缺少问题记录"))??;
    if normalize_qname(&question.name().to_string())? != expected_name
        || question.qtype().get() != qtype
        || question.qclass() != Class::IN
    {
        bail!("DNS响应问题记录与查询不一致");
    }
    Ok(())
}

pub(crate) fn validate_wire_response(
    response_wire: &[u8],
    request_wire: &[u8],
    reject_truncated: bool,
) -> Result<()> {
    validate_wire_response_checked(response_wire, request_wire, reject_truncated, false)
}

pub(crate) fn validate_wire_response_checked(
    response_wire: &[u8],
    request_wire: &[u8],
    reject_truncated: bool,
    require_edns: bool,
) -> Result<()> {
    let request = Message::parse_validated(request_wire)?;
    let response = Message::parse_validated(response_wire)?;
    let request_header = request.header();
    let response_header = response.header();
    let empty_error_response =
        response.flags().rcode() != Rcode::NOERROR && response_header.qdcount == 0;
    if request.flags().qr()
        || !response.flags().qr()
        || response_header.id != request_header.id
        || response.flags().opcode() != request.flags().opcode()
        || (reject_truncated && response.flags().tc())
        || (!empty_error_response && response_header.qdcount != request_header.qdcount)
    {
        bail!("固定DNS响应头与请求不一致");
    }
    if require_edns && !has_additional_rtype(&response, EDNS_OPT_RTYPE)? {
        bail!("防污染DNS响应缺少EDNS0 OPT记录");
    }
    if empty_error_response {
        return Ok(());
    }

    for (request_question, response_question) in request.questions().zip(response.questions()) {
        let request_question = request_question?;
        let response_question = response_question?;
        if !request_question
            .name()
            .to_string()
            .eq_ignore_ascii_case(&response_question.name().to_string())
            || request_question.qtype() != response_question.qtype()
            || request_question.qclass() != response_question.qclass()
        {
            bail!("固定DNS响应问题记录与请求不一致");
        }
    }
    Ok(())
}

fn age_seconds(cached_for: Duration) -> u32 {
    cached_for
        .as_secs()
        .saturating_add(u64::from(cached_for.subsec_nanos() != 0))
        .min(u64::from(u32::MAX)) as u32
}

/// 单次构建客户端 DNS 响应：合并 Fake-IP 替换、缓存 TTL 扣减以及客户端问题/ID/EDNS 还原。
pub(crate) fn build_response_from_message(
    message: &Message<'_>,
    qname: &str,
    qtype: u16,
    cached_for: Duration,
    fake_ips: Option<&FakeIpManager>,
    client_request: Option<&Message<'_>>,
) -> Result<Vec<u8>> {
    let (client_id, client_question, append_edns) = match client_request {
        Some(request) => {
            let req_q = request
                .questions()
                .next()
                .ok_or_else(|| anyhow!("客户端DNS请求缺少问题记录"))??;
            let append_edns = request.edns()?.is_some() && message.edns()?.is_none();
            (Some(request.id()), Some(req_q), append_edns)
        }
        None => (None, None, false),
    };

    let successful = message
        .effective_rcode()
        .is_ok_and(|rcode| rcode == Rcode::NOERROR);
    let mut ipv4 = None;
    let mut ipv6 = None;
    let mut modified = HashSet::new();

    if let Some(fake_ips) = fake_ips.filter(|_| successful && (qtype == 1 || qtype == 28)) {
        let expected = if qtype == 1 { Rtype::A } else { Rtype::AAAA };
        for record in message.answers() {
            let record = record?;
            if record.rtype() != expected {
                continue;
            }
            match record.data()? {
                RData::A(_) if qtype == 1 => {
                    if ipv4.is_none()
                        && let IpAddr::V4(value) = fake_ips.get_ip(qname, RecordType::A)?
                    {
                        ipv4 = Some(value);
                    }
                }
                RData::Aaaa(_) if qtype == 28 => {
                    if ipv6.is_none()
                        && let IpAddr::V6(value) = fake_ips.get_ip(qname, RecordType::Aaaa)?
                    {
                        ipv6 = Some(value);
                    }
                }
                _ => continue,
            }
            modified.insert(RrsetKey {
                section: Section::Answer,
                owner: normalize_qname(&record.name().to_string())?,
                rtype: record.rtype().get(),
            });
        }
    }

    let elapsed = (!cached_for.is_zero()).then(|| age_seconds(cached_for));
    let mut builder = MessageBuilder::new_vec();
    let flags = if modified.is_empty() {
        message.flags()
    } else {
        message.flags().with_ad(false)
    };
    builder.set_id(client_id.unwrap_or_else(|| message.id()));
    builder.set_flags(flags);
    builder.set_rcode(message.flags().rcode());

    if let Some(question) = client_question {
        builder.copy_question(&question)?;
    } else {
        for question in message.questions() {
            builder.copy_question(&question?)?;
        }
    }

    for (section, records) in [
        (Section::Answer, message.answers()),
        (Section::Authority, message.authority()),
        (Section::Additional, message.additional()),
    ] {
        for record in records {
            let record = record?;
            let data = record.data()?;
            if let RData::Rrsig(Rrsig { type_covered, .. }) = data
                && !modified.is_empty()
                && modified.contains(&RrsetKey {
                    section,
                    owner: normalize_qname(&record.name().to_string())?,
                    rtype: type_covered.get(),
                })
            {
                continue;
            }

            if fake_ips.is_some()
                && section == Section::Answer
                && qtype == 1
                && record.rtype() == Rtype::A
                && matches!(data, RData::A(_))
                && let Some(address) = ipv4
            {
                builder.push_record(
                    section,
                    record.name(),
                    record.class(),
                    FAKE_TTL,
                    &RData::A(A::new(address)),
                )?;
                continue;
            } else if fake_ips.is_some()
                && section == Section::Answer
                && qtype == 28
                && record.rtype() == Rtype::AAAA
                && matches!(data, RData::Aaaa(_))
                && let Some(address) = ipv6
            {
                builder.push_record(
                    section,
                    record.name(),
                    record.class(),
                    FAKE_TTL,
                    &RData::Aaaa(Aaaa::new(address)),
                )?;
                continue;
            }

            let ttl = match elapsed {
                Some(elapsed) if !matches!(record.rtype().get(), EDNS_OPT_RTYPE | TSIG_RTYPE) => {
                    record.ttl().saturating_sub(elapsed)
                }
                _ => record.ttl(),
            };
            builder.push_record(section, record.name(), record.class(), ttl, &data)?;
        }
    }

    if append_edns {
        // 本地DNS处理不转发客户端的EDNS选项，但响应仍保留EDNS能力协商。
        let root = NameBuf::from_str(".")?;
        builder.push_additional(&root, Class::new(1232), 0, &Opt::EMPTY)?;
    }

    Ok(builder.finish())
}

#[cfg(test)]
#[path = "response_test.rs"]
mod tests;
