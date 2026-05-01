use tokio::net::UdpSocket as AsyncUdpSocket;
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use hickory_proto::op::{Message, ResponseCode, MessageType, OpCode};
use hickory_proto::rr::{Record, RData, RecordType, Name, DNSClass};
use anyhow::{Result, anyhow};
use crate::rules::{RuleMatcher, HijackResponse};

const UPSTREAM_DNS: &str = "8.8.8.8:53";
const TTL: u32 = 300;

pub async fn process_query(
    request_bytes: &[u8],
    matcher: &RuleMatcher,
) -> Result<Vec<u8>> {
    // Parse the DNS request
    let message = Message::from_vec(request_bytes)?;

    if message.op_code() != OpCode::Query {
        return Err(anyhow!("Only standard DNS queries are supported"));
    }

    // Get the first question (simple DNS queries typically have one)
    let questions = message.queries();
    if questions.is_empty() {
        return Err(anyhow!("No questions in DNS request"));
    }

    let question = &questions[0];
    let qname = question.name();
    let qtype = question.query_type();

    // Check for hijack rule
    if let Some(rule) = matcher.find_rule(qname, qtype) {
        return build_hijacked_response(&message, qname, qtype, rule);
    }

    // Forward to upstream DNS
    forward_to_upstream(&message).await
}

async fn forward_to_upstream(message: &Message) -> Result<Vec<u8>> {
    let socket = AsyncUdpSocket::bind("0.0.0.0:0").await?;
    socket.connect(UPSTREAM_DNS).await?;

    // Send request to upstream
    let request_bytes = message.to_vec()?;
    socket.send(&request_bytes).await?;

    // Receive response with timeout
    let mut buf = vec![0u8; 512];
    let len = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        socket.recv(&mut buf)
    ).await??;

    Ok(buf[..len].to_vec())
}

fn build_hijacked_response(
    request: &Message,
    qname: &Name,
    _qtype: RecordType,
    rule: &crate::rules::HijackRule
) -> Result<Vec<u8>> {
    let mut response = Message::new();
    response.set_id(request.id());
    response.set_message_type(MessageType::Response);
    response.set_op_code(OpCode::Query);

    // Set flags: QR=1 (Response), AA=1 (Authoritative), RA=1
    response.set_recursion_available(true);
    response.set_authoritative(true);
    response.set_response_code(ResponseCode::NoError);

    // Copy the question
    response.add_queries(request.queries().iter().cloned().collect::<Vec<_>>());

    // Add the hijacked answer
    let record = match &rule.response {
        HijackResponse::A(ipv4) => {
            let mut r = Record::new();
            r.set_name(qname.clone());
            r.set_dns_class(DNSClass::IN);
            r.set_ttl(TTL);
            r.set_record_type(RecordType::A);
            r.set_data(Some(RData::A(hickory_proto::rr::rdata::A(*ipv4))));
            r
        },

        HijackResponse::AAAA(ipv6) => {
            let mut r = Record::new();
            r.set_name(qname.clone());
            r.set_dns_class(DNSClass::IN);
            r.set_ttl(TTL);
            r.set_record_type(RecordType::AAAA);
            r.set_data(Some(RData::AAAA(hickory_proto::rr::rdata::AAAA(*ipv6))));
            r
        },

        HijackResponse::SRV { priority, weight, port, target } => {
            let target_name = Name::parse(target, None)
                .unwrap_or_else(|_| Name::parse("localproxy.", None).unwrap());

            let mut r = Record::new();
            r.set_name(qname.clone());
            r.set_dns_class(DNSClass::IN);
            r.set_ttl(TTL);
            r.set_record_type(RecordType::SRV);

            let srv = hickory_proto::rr::rdata::SRV::new(
                *priority,
                *weight,
                *port,
                target_name,
            );
            r.set_data(Some(RData::SRV(srv)));
            r
        }
    };

    response.add_answer(record);
    Ok(response.to_vec()?)
}

pub async fn handle_udp_query(
    socket: &AsyncUdpSocket,
    data: &[u8],
    client_addr: std::net::SocketAddr,
    matcher: &RuleMatcher,
) -> Result<()> {
    match process_query(data, matcher).await {
        Ok(response_bytes) => {
            socket.send_to(&response_bytes, client_addr).await?;
        }
        Err(e) => {
            eprintln!("Error processing query from {}: {}", client_addr, e);
        }
    }
    Ok(())
}

pub async fn handle_tcp_stream(
    mut stream: TcpStream,
    matcher: &RuleMatcher,
) -> Result<()> {
    // Read the 2-byte length prefix
    let mut length_prefix = [0u8; 2];
    stream.read_exact(&mut length_prefix).await?;

    let length = u16::from_be_bytes(length_prefix) as usize;

    // Read the message
    let mut message_bytes = vec![0u8; length];
    stream.read_exact(&mut message_bytes).await?;

    // Process the query
    match process_query(&message_bytes, matcher).await {
        Ok(response_bytes) => {
            // Write response with length prefix
            stream.write_all(&response_bytes.len().to_be_bytes()).await?;
            stream.write_all(&response_bytes).await?;
        }
        Err(e) => {
            eprintln!("Error processing TCP query: {}", e);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleMatcher;
    use hickory_proto::op::Message;

    #[tokio::test]
    async fn test_forward_to_upstream() {
        let mut message = Message::new();
        message.add_query(hickory_proto::op::Query::query(Name::parse("example.com.", None).unwrap(), RecordType::A));

        let result = forward_to_upstream(&message).await;
        assert!(result.is_ok()); // Will succeed if we can reach 8.8.8.8
    }

    #[tokio::test]
    async fn test_build_hijacked_response() {
        let mut matcher = RuleMatcher::new();
        matcher.add_rule(crate::rules::HijackRule {
            domain: Name::parse("example.com.", None).unwrap(),
            response: crate::rules::HijackResponse::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        });

        let mut request = Message::new();
        request.set_id(123);
        request.add_query(hickory_proto::op::Query::query(Name::parse("example.com.", None).unwrap(), RecordType::A));

        let response = build_hijacked_response(
            &request,
            &Name::parse("example.com.", None).unwrap(),
            RecordType::A,
            &matcher.find_rule(&Name::parse("example.com.", None).unwrap(), RecordType::A).unwrap()
        ).unwrap();

        let parsed_response = Message::from_vec(&response).unwrap();
        assert_eq!(parsed_response.id(), 123);
        assert!(!parsed_response.answers().is_empty());
        assert_eq!(parsed_response.answers()[0].rr_type(), RecordType::A);
    }
}