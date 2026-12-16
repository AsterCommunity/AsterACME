//! Optional TXT precheck adapter with one resolver shared across the stage.
use crate::resolver::{self, InitializationError};
use aster_acme::{
    issuance::ValidationRequirement,
    precheck::{Check, Failure},
    solver::ExecutionContext,
};
use async_trait::async_trait;
use hickory_resolver::TokioResolver;

/// No publication, mutation or CA validation is performed.
pub struct Txt {
    resolver: TokioResolver,
}
impl Txt {
    /// Inject an existing resolver, including application-specific DNS configuration.
    #[must_use]
    pub const fn new(resolver: TokioResolver) -> Self {
        Self { resolver }
    }

    /// Load the operator's recursive resolver configuration; no DNS query yet.
    /// # Errors
    /// Preserves the failed initialization stage and underlying resolver cause.
    pub fn system() -> Result<Self, InitializationError> {
        Ok(Self {
            resolver: resolver::system()?,
        })
    }
}
#[async_trait]
impl Check for Txt {
    type Input = ValidationRequirement;
    type Output = bool;
    async fn observe(&self, input: &Self::Input, _: &ExecutionContext) -> Result<bool, Failure> {
        let (name, value) = match input {
            ValidationRequirement::Dns01 { name, value } => (name.as_str(), value.as_str()),
            ValidationRequirement::DnsPersist01 { record } => {
                (record.name.as_str(), record.value.as_str())
            }
            ValidationRequirement::Http01 { .. } | ValidationRequirement::TlsAlpn01 { .. } => {
                return Err(Failure::UnsupportedInput);
            }
        };
        observe_lookup(self.resolver.txt_lookup(format!("{name}.")).await, value).map_err(|error| {
            Failure::LookupFailed {
                reason: error.to_string(),
            }
        })
    }
}

fn observe_lookup(
    lookup: Result<hickory_resolver::lookup::Lookup, hickory_resolver::net::NetError>,
    expected: &str,
) -> Result<bool, hickory_resolver::net::NetError> {
    match lookup {
        Ok(lookup) => Ok(txt_value_present(lookup.answers(), expected)),
        Err(error) if crate::dns::empty_answer(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

// A TXT RR can contain several character strings; concatenate within that RR only.
// Distinct RRs at one owner must not be concatenated or treated as replacements.
fn txt_value_present(records: &[hickory_resolver::proto::rr::Record], expected: &str) -> bool {
    records.iter().any(|record| match &record.data {
        hickory_resolver::proto::rr::RData::TXT(txt) => txt
            .txt_data
            .iter()
            .flat_map(|part| part.iter().copied())
            .eq(expected.bytes()),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use crate::txt::*;
    use aster_acme::precheck::Runner;
    use hickory_resolver::{
        Resolver,
        config::{NameServerConfig, ResolverConfig},
        net::{NetError, NoRecords, runtime::TokioRuntimeProvider},
        proto::{
            op::{Message, MessageType, OpCode, Query, ResponseCode},
            rr::{Name, RData, Record, RecordType, rdata::TXT},
        },
    };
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
                        RData::TXT(TXT::new(vec!["token".into(), ".thumb".into()])),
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
            ValidationRequirement::Dns01 {
                name: "_acme-challenge.one.example".into(),
                value: "token.thumb".into(),
            },
            ValidationRequirement::Dns01 {
                name: "_acme-challenge.two.example".into(),
                value: "wrong".into(),
            },
            ValidationRequirement::DnsPersist01 {
                record: aster_acme::challenge::dns_persist::DnsPersistRecord {
                    name: aster_acme::identifier::DnsName::new("_validation-persist.three.example")
                        .unwrap(),
                    value: "token.thumb".into(),
                },
            },
            ValidationRequirement::Http01 {
                url: "http://example.com/".into(),
                path: "/".into(),
                content: "token.thumb".into(),
            },
            ValidationRequirement::Dns01 {
                name: "_acme-challenge.four.example".into(),
                value: "token.thumb".into(),
            },
        ];
        let execution = ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(3),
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
                reason: expected_reason,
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
                RData::TXT(TXT::new(vec!["first".into(), "-value".into()])),
            ),
            Record::from_rdata(owner, 30, RData::TXT(TXT::new(vec!["second-value".into()]))),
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
}
