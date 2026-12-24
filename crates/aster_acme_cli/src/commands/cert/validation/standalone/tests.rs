//! Real loopback sockets exercise parsing, publication, bounds and release semantics.
use crate::commands::cert::validation::standalone::*;
use crate::commands::cert::validation::tests::ReadyOutcomeExt as _;
use crate::commands::cert::validation::tests::publications;
use crate::commands::cert::validation::tests::{THUMBPRINT, execution, http01, progress};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn material(domain: &str, token: &str) -> ChallengeMaterial {
    http01(domain, token)
}

/// Same host and token bound to another account key: different response content.
fn rebound(domain: &str, token: &str) -> ChallengeMaterial {
    let ChallengeMaterial::Http01(mut response) = http01(domain, token) else {
        unreachable!("http01 builds HTTP-01 material");
    };
    response.key_authorization = aster_acme::challenge::KeyAuthorization::new(
        &response.token,
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA",
    )
    .unwrap();
    ChallengeMaterial::Http01(response)
}

const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz012345";
const OTHER: &str = "zyxwvutsrqponmlkjihgfedcba987654";

async fn start() -> (Standalone, SocketAddr) {
    let solver = Standalone::new(([127, 0, 0, 1], 0).into(), progress());
    solver
        .ready(
            &publications(&[
                material("example.com", TOKEN),
                material("other.example", OTHER),
            ]),
            &execution(),
        )
        .await
        .unwrap();
    let address = solver.listener.lock().await.as_ref().unwrap().addresses[0];
    (solver, address)
}

async fn request(address: SocketAddr, request: &str) -> String {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut output = String::new();
        if let Err(error) = stream.read_to_string(&mut output).await {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        output
    })
    .await
    .unwrap()
}

async fn assert_released(address: SocketAddr) {
    // Shutdown joins all tasks; bindability proves the listener is actually gone.
    let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
    drop(rebound);
}

#[tokio::test]
async fn exact_host_path_get_multiple_domains_and_tokens_only() {
    let (solver, address) = start().await;
    for (host, token) in [
        ("example.com", TOKEN),
        ("EXAMPLE.COM:80", TOKEN),
        ("example.com.", TOKEN),
        ("other.example", OTHER),
    ] {
        let response = request(
            address,
            &format!("GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with(&format!("{token}.{THUMBPRINT}")));
        assert!(response.contains("cache-control: no-store"));
    }
    for (host, path) in [
        (
            "unrelated.example",
            format!("/.well-known/acme-challenge/{TOKEN}"),
        ),
        (
            "example.com",
            format!("/.well-known/acme-challenge/{OTHER}"),
        ),
        ("example.com", "/".into()),
        ("example.com", "/private-key.pk8".into()),
        ("example.com", "/.well-known/acme-challenge/../token".into()),
        (
            "example.com",
            format!("/.well-known/acme-challenge/{TOKEN}?extra=1"),
        ),
        (
            "example.com",
            "/.well-known/acme-challenge/%61bcdefghijklmnopqrstuvwxyz012345".into(),
        ),
    ] {
        let response = request(
            address,
            &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        assert!(!response.contains(THUMBPRINT));
    }
    solver.shutdown().await;
    assert_released(address).await;
}

#[tokio::test]
async fn rejects_other_methods_proxy_requests_bodies_and_ambiguous_hosts() {
    let (solver, address) = start().await;
    for method in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS", "CONNECT"] {
        let response = request(
            address,
            &format!(
                "{method} /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: example.com\r\n\r\n"
            ),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 405"), "{response}");
        assert!(!response.contains(THUMBPRINT));
    }
    for raw in [
        format!(
            "GET http://example.com/.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ),
        format!("GET /.well-known/acme-challenge/{TOKEN} HTTP/1.0\r\n\r\n"),
        format!(
            "GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: example.com\r\nHost: other.example\r\n\r\n"
        ),
        format!(
            "GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\n\r\nx"
        ),
        format!(
            "GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
    ] {
        let response = request(address, &raw).await;
        assert!(!response.starts_with("HTTP/1.1 200"));
        assert!(!response.starts_with("HTTP/1.0 200"));
        assert!(!response.contains(THUMBPRINT));
    }
    solver.shutdown().await;
}

#[tokio::test]
async fn idempotent_publication_can_add_material_but_never_replace_it() {
    let (solver, address) = start().await;
    solver
        .ready(
            &publications(&[material("example.com", TOKEN)]),
            &execution(),
        )
        .await
        .unwrap();
    solver
        .ready(
            &publications(&[material("example.com", OTHER)]),
            &execution(),
        )
        .await
        .unwrap();
    assert_eq!(
        solver.listener.lock().await.as_ref().unwrap().addresses,
        vec![address]
    );
    let changed = rebound("example.com", TOKEN);
    assert!(
        solver
            .ready(&publications(&[changed]), &execution())
            .await
            .is_err()
    );
    let response = request(
        address,
        &format!("GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: example.com\r\n\r\n"),
    )
    .await;
    assert!(response.ends_with(&format!("{TOKEN}.{THUMBPRINT}")));
    assert!(
        solver
            .cleanup(&publications(&[]), &execution())
            .await
            .unwrap()
            .failure
            .is_none()
    );
    solver.shutdown().await;
    assert_released(address).await;
}

#[tokio::test]
async fn occupied_port_fails_without_displacing_existing_server() {
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = occupied.local_addr().unwrap();
    let solver = Standalone::new(address, progress());
    let error = solver
        .ready(
            &publications(&[material("example.com", TOKEN)]),
            &execution(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        IssueError::Publication(aster_acme::issuance::PublicationError::Listener {
            kind: aster_acme::issuance::ListenerKind::Standalone,
            address: reported,
            failure: aster_acme::issuance::ListenerFailure::Bind { .. },
        }) if reported == address
    ));
    assert!(tokio::net::TcpStream::connect(address).await.is_ok());
}

async fn wait_finished(solver: &Standalone) {
    // A real-time bound: the deadline case pauses Tokio's clock, so a Tokio
    // timeout could wait on that paused clock instead of failing the test.
    let until = std::time::Instant::now() + Duration::from_secs(1);
    while !solver.listener.lock().await.as_ref().unwrap().is_finished() {
        assert!(std::time::Instant::now() < until, "listener did not stop");
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn cancelled_expired_contexts_do_not_bind_and_active_services_stop() {
    use aster_acme::solver::Deadline;
    for expired in [false, true] {
        let context = ExecutionContext {
            deadline: if expired {
                Deadline::At(Instant::now())
            } else {
                Deadline::Unbounded
            },
            ..execution()
        };
        if !expired {
            context.cancellation.cancel();
        }
        let solver = Standalone::new(([127, 0, 0, 1], 0).into(), progress());
        let result = solver
            .ready(&publications(&[material("example.com", TOKEN)]), &context)
            .await;
        assert!(matches!(
            (expired, result),
            (false, Err(IssueError::Cancelled)) | (true, Err(IssueError::TimedOut))
        ));
        assert!(solver.listener.lock().await.is_none());
    }
    // With no deadline, only cancellation can stop the active listener.
    let context = ExecutionContext {
        deadline: Deadline::Unbounded,
        ..execution()
    };
    let solver = Standalone::new(([127, 0, 0, 1], 0).into(), progress());
    solver
        .ready(&publications(&[material("example.com", TOKEN)]), &context)
        .await
        .unwrap();
    let address = solver.listener.lock().await.as_ref().unwrap().addresses[0];
    let _idle = tokio::net::TcpStream::connect(address).await.unwrap();
    context.cancellation.cancel();
    wait_finished(&solver).await;
    solver.shutdown().await;
    assert_released(address).await;

    // A paused clock advances only after the idle client is connected; pausing
    // earlier would let socket waits move the deadline past the listener.
    let budget = Duration::from_secs(60);
    let context = ExecutionContext {
        deadline: Deadline::At(Instant::now() + budget),
        ..execution()
    };
    let solver = Standalone::new(([127, 0, 0, 1], 0).into(), progress());
    solver
        .ready(&publications(&[material("example.com", TOKEN)]), &context)
        .await
        .unwrap();
    let address = solver.listener.lock().await.as_ref().unwrap().addresses[0];
    let _idle = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(budget + Duration::from_secs(1)).await;
    wait_finished(&solver).await;
    solver.shutdown().await;
    assert_released(address).await;
}

#[tokio::test]
async fn drop_releases_socket_and_idle_connections() {
    let (solver, address) = start().await;
    let mut idle = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::task::yield_now().await;
    drop(solver);
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Ok(listener) = tokio::net::TcpListener::bind(address).await {
                drop(listener);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut byte = [0];
    match tokio::time::timeout(Duration::from_secs(1), idle.read(&mut byte))
        .await
        .unwrap()
    {
        Ok(count) => assert_eq!(count, 0),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
}

#[tokio::test]
async fn oversized_headers_are_rejected_without_stopping_listener() {
    let (solver, address) = start().await;
    let response = request(
        address,
        &format!(
            "GET / HTTP/1.1\r\nHost: example.com\r\nX-Large: {}\r\n\r\n",
            "a".repeat(9000)
        ),
    )
    .await;
    // Some kernels reset a socket closed with unread oversized input before
    // delivering Hyper's 431. Both reject it; neither exposes challenge content.
    assert!(response.is_empty() || response.starts_with("HTTP/1.1 431"));
    assert!(
        solver
            .ready(
                &publications(&[material("example.com", TOKEN)]),
                &execution()
            )
            .await
            .unwrap()
            .outcome
            .is_ready()
    );
    solver.shutdown().await;
}

#[test]
fn material_validation_rejects_other_methods_oversized_responses_and_conflicts() {
    assert!(validate(&[]).is_err());
    assert!(
        validate(&[ChallengeMaterial::Dns01(
            aster_acme::challenge::dns01::Dns01Record {
                record_name: aster_acme::identifier::DnsName::new("x").unwrap(),
                txt_value: "y".into()
            }
        )])
        .is_err()
    );
    // RFC 8738 section 5: IP-literal hosts are valid challenge material. The
    // bracketed IPv6 form normalizes to the same routing key a CA's Host
    // header uses.
    for host in ["127.0.0.1", "192.0.2.1", "2001:db8::1"] {
        let table = validate(&[material(host, TOKEN)]).unwrap();
        assert!(
            table.contains_key(&(
                host.to_owned(),
                format!("/.well-known/acme-challenge/{TOKEN}")
            )),
            "accepted {host}"
        );
    }
    assert!(validate(&[material("example.com", &"a".repeat(8192))]).is_err());
    let first = material("example.com", TOKEN);
    let other = rebound("example.com", TOKEN);
    assert!(validate(&[first.clone(), other]).is_err());
    assert_eq!(validate(&[first.clone(), first]).unwrap().len(), 1);
}

#[tokio::test]
async fn ipv6_listener_uses_same_lifecycle_when_loopback_is_available() {
    let solver = Standalone::new("[::1]:0".parse().unwrap(), progress());
    if tokio::net::TcpListener::bind("[::1]:0").await.is_err() {
        return;
    }
    solver
        .ready(
            &publications(&[material("example.com", TOKEN)]),
            &execution(),
        )
        .await
        .unwrap();
    let address = solver.listener.lock().await.as_ref().unwrap().addresses[0];
    assert!(
        request(
            address,
            &format!(
                "GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: example.com\r\n\r\n"
            )
        )
        .await
        .starts_with("HTTP/1.1 200")
    );
    solver.shutdown().await;
    assert_released(address).await;
}

#[tokio::test]
async fn listener_stopped_while_challenges_are_outstanding_reports_its_own_failure() {
    let solver = Standalone::new(([127, 0, 0, 1], 0).into(), progress());
    let first = execution();
    solver
        .ready(&publications(&[material("example.com", TOKEN)]), &first)
        .await
        .unwrap();
    // Ending the first invocation's context stops the listener task it started.
    first.cancellation.cancel();
    while !solver.listener.lock().await.as_ref().unwrap().is_finished() {
        tokio::task::yield_now().await;
    }
    let error = solver
        .ready(
            &publications(&[material("other.example", OTHER)]),
            &execution(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        IssueError::Publication(aster_acme::issuance::PublicationError::Listener {
            kind: aster_acme::issuance::ListenerKind::Standalone,
            failure: aster_acme::issuance::ListenerFailure::Stopped,
            ..
        })
    ));
    solver.shutdown().await;
}
