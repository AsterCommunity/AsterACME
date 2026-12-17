//! TXT observation classification and the injected-resolver precheck adapter.
use crate::txt::*;
use aster_acme::precheck::Runner;
use aster_acme::solver::Deadline;
use hickory_resolver::{
    Resolver,
    config::{NameServerConfig, ResolverConfig},
    net::{NetError, NoRecords, runtime::TokioRuntimeProvider},
    proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, Record, RecordType, rdata::TXT},
    },
};
use std::time::{Duration, Instant};
#[tokio::test]
async fn embedded_txt_checker_uses_injected_resolver_and_reports_mismatch_without_rejection() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut bytes = [0; 4096];
        loop {
            let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
            let request = Message::from_vec(&bytes[..length]).unwrap();
            let query = request.queries[0].clone();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.metadata.recursion_desired = true;
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            if query.name().to_ascii() == "_acme-challenge.four.example." {
                response.metadata.response_code =
                    hickory_resolver::proto::op::ResponseCode::ServFail;
            } else {
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    0,
                    RData::TXT(
                        TXT::try_new(["token", ".thumb"].into_iter().map(str::as_bytes)).unwrap(),
                    ),
                ));
            }
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let mut nameserver = NameServerConfig::udp(address.ip());
    nameserver.connections[0].port = address.port();
    let mut builder = Resolver::builder_with_config(
        ResolverConfig::from_parts(None, vec![], vec![nameserver]),
        TokioRuntimeProvider::default(),
    );
    builder.options_mut().attempts = 1;
    let resolver = builder.build().unwrap();
    let check = Txt::new(resolver);
    let inputs = [
        ChallengeMaterial::Dns01(aster_acme::challenge::dns01::Dns01Record {
            record_name: aster_acme::identifier::DnsName::new("_acme-challenge.one.example")
                .unwrap(),
            txt_value: "token.thumb".into(),
        }),
        ChallengeMaterial::Dns01(aster_acme::challenge::dns01::Dns01Record {
            record_name: aster_acme::identifier::DnsName::new("_acme-challenge.two.example")
                .unwrap(),
            txt_value: "wrong".into(),
        }),
        ChallengeMaterial::DnsPersist01(aster_acme::challenge::dns_persist::DnsPersistRecord {
            name: aster_acme::identifier::DnsName::new("_validation-persist.three.example")
                .unwrap(),
            value: "token.thumb".into(),
        }),
        ChallengeMaterial::Http01(
            aster_acme::challenge::http01::Http01Response::derive(
                &aster_acme::identifier::Identifier::new("example.com").unwrap(),
                &aster_acme::challenge::ChallengeToken::new("long-enough-opaque-challenge-token")
                    .unwrap(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )
            .unwrap(),
        ),
        ChallengeMaterial::Dns01(aster_acme::challenge::dns01::Dns01Record {
            record_name: aster_acme::identifier::DnsName::new("_acme-challenge.four.example")
                .unwrap(),
            txt_value: "token.thumb".into(),
        }),
    ];
    let execution = ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: Deadline::At(Instant::now() + Duration::from_secs(3)),
    };
    let report = Runner::default()
        .run(&check, &inputs, &execution)
        .await
        .unwrap();
    assert_eq!(report.observations[0].result, Ok(true));
    assert_eq!(report.observations[1].result, Ok(false));
    assert_eq!(report.observations[2].result, Ok(true));
    assert_eq!(
        report.observations[3].result,
        Err(Failure::UnsupportedInput)
    );
    let expected_reason =
        hickory_resolver::net::NetError::from(hickory_resolver::net::DnsError::ResponseCode(
            hickory_resolver::proto::op::ResponseCode::ServFail,
        ))
        .to_string();
    assert_eq!(
        report.observations[4].result,
        Err(Failure::LookupFailed {
            cause: aster_acme::precheck::LookupCause::Dns,
            detail: expected_reason,
        })
    );
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

#[test]
fn txt_chunks_join_within_one_record_and_multiple_values_coexist() {
    let owner = Name::from_ascii("_acme-challenge.example.com.").unwrap();
    let records = [
        Record::from_rdata(
            owner.clone(),
            30,
            RData::TXT(TXT::try_new(["first", "-value"].into_iter().map(str::as_bytes)).unwrap()),
        ),
        Record::from_rdata(
            owner,
            30,
            RData::TXT(TXT::try_new(["second-value"].into_iter().map(str::as_bytes)).unwrap()),
        ),
    ];
    assert!(txt_value_present(&records, "first-value"));
    assert!(txt_value_present(&records, "second-value"));
    assert!(!txt_value_present(&records, "first-valuesecond-value"));
    assert!(!txt_value_present(&records, "missing"));
    assert!(!txt_value_present(&[], "missing"));
}

#[test]
fn negative_answers_are_absent_but_server_failures_keep_the_resolver_cause() {
    let query = || {
        Query::query(
            Name::from_ascii("_acme-challenge.example.com.").unwrap(),
            RecordType::TXT,
        )
    };
    let nodata = NetError::from(NoRecords::new(query(), ResponseCode::NoError));
    let nxdomain = NetError::from(NoRecords::new(query(), ResponseCode::NXDomain));
    assert!(!observe_lookup(Err(nodata), "expected").unwrap());
    assert!(!observe_lookup(Err(nxdomain), "expected").unwrap());

    let servfail = NetError::from(NoRecords::new(query(), ResponseCode::ServFail));
    let expected_reason = servfail.to_string();
    assert_eq!(
        observe_lookup(Err(servfail), "expected")
            .unwrap_err()
            .to_string(),
        expected_reason
    );
    assert!(matches!(
        observe_lookup(Err(NetError::Timeout), "expected"),
        Err(NetError::Timeout)
    ));
}
