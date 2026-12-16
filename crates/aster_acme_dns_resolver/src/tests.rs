use crate::SystemDns;
use aster_acme_dns::{ProviderExecution, routing::DnsLookup, routing::resolve};
use hickory_resolver::{
    Resolver,
    config::{NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::{
        op::{Message, MessageType, OpCode, ResponseCode},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{CNAME, TXT},
        },
    },
};
#[tokio::test]
async fn loopback_dns_preserves_cname_owner_and_joins_txt_chunks_per_rr() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut bytes = [0_u8; 4096];
        loop {
            let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
            let request = Message::from_vec(&bytes[..length]).unwrap();
            let query = request.queries[0].clone();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.metadata.recursion_desired = true;
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            match query.query_type() {
                RecordType::CNAME if query.name().to_ascii() == "_acme-challenge.example.com." => {
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        0,
                        RData::CNAME(CNAME(
                            Name::from_ascii("delegated.validation.net.").unwrap(),
                        )),
                    ));
                }
                RecordType::TXT => {
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        0,
                        RData::TXT(
                            TXT::try_new(["expected", "-value"].into_iter().map(str::as_bytes))
                                .unwrap(),
                        ),
                    ));
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        0,
                        RData::TXT(
                            TXT::try_new(["unrelated"].into_iter().map(str::as_bytes)).unwrap(),
                        ),
                    ));
                }
                _ => {
                    response.metadata.response_code = ResponseCode::NoError;
                }
            }
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let mut server_config = NameServerConfig::udp(address.ip());
    server_config.connections[0].port = address.port();
    let resolver = Resolver::builder_with_config(
        ResolverConfig::from_parts(None, vec![], vec![server_config]),
        TokioRuntimeProvider::default(),
    )
    .build()
    .unwrap();
    let lookup = SystemDns::with_resolver(resolver);
    let scope = ProviderExecution {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
    };
    let chain = resolve(
        &lookup,
        "_acme-challenge.example.com",
        &["validation.net".into()],
        &scope,
    )
    .await
    .unwrap();
    assert_eq!(
        chain,
        ["_acme-challenge.example.com.", "delegated.validation.net."]
    );
    assert_eq!(
        lookup.txt("delegated.validation.net.").await.unwrap(),
        [b"expected-value".to_vec(), b"unrelated".to_vec()]
    );
    server.abort();
}
