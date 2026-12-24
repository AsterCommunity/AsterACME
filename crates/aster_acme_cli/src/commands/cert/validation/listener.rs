//! Invocation-owned TCP service supervision, shared by HTTP-01 and future TLS-ALPN.
//! Protocol parsing stays in each handler. No detached connections survive shutdown.
use aster_acme::{
    issuance::{IssueError, ListenerFailure, ListenerKind, PublicationError},
    solver::ExecutionContext,
};
use socket2::SockRef;
use std::{
    future::{Future, poll_fn},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    task::Poll,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

const MAX_CONNECTIONS: usize = 64;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Listener {
    pub(super) addresses: Vec<SocketAddr>,
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl Listener {
    /// Binding completes before readiness or a CA acknowledgement is reported.
    /// A TLS-ALPN handler can perform its handshake inside the same bounded task.
    pub(super) async fn bind<F, Fut>(
        kind: ListenerKind,
        address: SocketAddr,
        execution: &ExecutionContext,
        handler: F,
    ) -> Result<Self, IssueError>
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listeners = execution
            .run(async { bind_with(address, open_socket) })
            .await
            .map_err(IssueError::from)?
            .map_err(|error| PublicationError::Listener {
                kind,
                address,
                failure: ListenerFailure::Bind {
                    detail: error.to_string(),
                },
            })?;
        let addresses = listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect::<io::Result<Vec<_>>>()
            .map_err(|error| PublicationError::Listener {
                kind,
                address,
                failure: ListenerFailure::Address {
                    detail: error.to_string(),
                },
            })?;
        Ok(Self::serve(addresses, listeners, execution, handler))
    }

    fn serve<F, Fut>(
        addresses: Vec<SocketAddr>,
        mut listeners: Vec<TcpListener>,
        execution: &ExecutionContext,
        handler: F,
    ) -> Self
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        let cancellation = execution.cancellation.clone();
        let deadline = execution.deadline;
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            let mut retry_at = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    biased;
                    () = stopped.cancelled() => break,
                    () = cancellation.cancelled() => break,
                    () = deadline.reached() => break,
                    _ = connections.join_next(), if !connections.is_empty() => {},
                    accepted = async { tokio::time::sleep_until(retry_at).await; accept_any(&mut listeners).await }, if connections.len() < MAX_CONNECTIONS => {
                        match accepted {
                            Ok((stream, _)) => {
                                let serving = handler(stream);
                                connections.spawn(async move {
                                    let _ = tokio::time::timeout(CONNECTION_TIMEOUT, serving).await;
                                });
                            }
                            Err(error) => {
                                if retry_accept(&error) {
                                    // Backoff lives inside the accept branch, so
                                    // shutdown and deadlines remain responsive.
                                    retry_at = tokio::time::Instant::now() + Duration::from_millis(50);
                                    tracing::debug!(kind = ?error.kind(), "Challenge listener accept failed transiently; retrying");
                                } else {
                                    tracing::warn!(kind = ?error.kind(), "Challenge listener accept failed; closing listener");
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            // Close the public sockets first, then abort and join active handlers.
            drop(listeners);
            connections.shutdown().await;
        });
        Self {
            addresses,
            stop,
            task: Some(task),
        }
    }

    pub(super) fn address_display(&self) -> String {
        self.addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(super) fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub(super) async fn shutdown(mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Polls every bound socket; rotating the start keeps one busy stack from starving another.
async fn accept_any(listeners: &mut [TcpListener]) -> io::Result<(TcpStream, SocketAddr)> {
    if listeners.len() > 1 {
        listeners.rotate_left(1);
    }
    poll_fn(|context| {
        for listener in listeners.iter() {
            if let Poll::Ready(result) = listener.poll_accept(context) {
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    })
    .await
}

/// One socket the listener must bind. Wildcard addresses expand into separate
/// IPv4 and IPv6 targets so IPv4 reachability never depends on the host's
/// `net.ipv6.bindv6only` default; other addresses are bound as configured.
#[derive(Clone, Copy)]
struct BindTarget {
    address: SocketAddr,
    v6_only: bool,
}

fn bind_targets(address: SocketAddr) -> Vec<BindTarget> {
    if !address.ip().is_unspecified() {
        return vec![BindTarget {
            address,
            v6_only: false,
        }];
    }
    let port = address.port();
    vec![
        BindTarget {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            v6_only: false,
        },
        BindTarget {
            address: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            v6_only: true,
        },
    ]
}

/// Binds through an injected socket factory so tests can supply pre-bound
/// sockets without a particular address family. Every expanded family that the
/// host lacks is skipped; any other failure aborts the whole bind before a
/// caller can acknowledge a challenge.
fn bind_with(
    address: SocketAddr,
    mut open: impl FnMut(BindTarget) -> io::Result<TcpListener>,
) -> io::Result<Vec<TcpListener>> {
    let targets = bind_targets(address);
    let expanded = targets.len() > 1;
    let mut listeners = Vec::with_capacity(targets.len());
    let mut port = address.port();
    let mut unavailable = None;
    for target in targets {
        let mut target = target;
        target.address.set_port(port);
        match open(target) {
            Ok(listener) => {
                // A wildcard port zero bind resolves the port on the first stack.
                if port == 0 {
                    port = listener.local_addr()?.port();
                }
                listeners.push(listener);
            }
            Err(error) if expanded && family_unavailable(&error) => unavailable = Some(error),
            Err(error) if expanded => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{}: {error}", target.address),
                ));
            }
            Err(error) => return Err(error),
        }
    }
    if listeners.is_empty() {
        return Err(unavailable.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no wildcard address family is available",
            )
        }));
    }
    Ok(listeners)
}

/// Raw `EAFNOSUPPORT` values, which std reports as `ErrorKind::Uncategorized`.
#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const EAFNOSUPPORT: i32 = 47;
#[cfg(target_os = "windows")]
const EAFNOSUPPORT: i32 = 10047;
#[cfg(not(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "windows"
)))]
const EAFNOSUPPORT: i32 = 97;

fn family_unavailable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
    ) || error.raw_os_error() == Some(EAFNOSUPPORT)
}

fn open_socket(target: BindTarget) -> io::Result<TcpListener> {
    let socket = match target.address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => {
            let socket = TcpSocket::new_v6()?;
            if target.v6_only {
                SockRef::from(&socket).set_only_v6(true)?;
            }
            socket
        }
    };
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(target.address)?;
    socket.listen(1024)
}

fn retry_accept(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::OutOfMemory)
        // Unix ENFILE/EMFILE and Winsock WSAEMFILE/WSAENOBUFS.
        || matches!(error.raw_os_error(), Some(23 | 24 | 10024 | 10055))
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Dropping the solver must not leave a background server running.
        self.stop.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::cert::validation::listener::*;
    use crate::commands::cert::validation::tests::execution;
    use std::cell::RefCell;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct Active(Arc<AtomicUsize>);
    impl Drop for Active {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn concurrency_is_bounded_and_shutdown_joins_all_handlers() {
        let active = Arc::new(AtomicUsize::new(0));
        let count = active.clone();
        let controls = ExecutionContext {
            deadline: aster_acme::solver::Deadline::At(
                std::time::Instant::now() + Duration::from_secs(10),
            ),
            ..execution()
        };
        let listener = Listener::bind(
            ListenerKind::Standalone,
            ([127, 0, 0, 1], 0).into(),
            &controls,
            move |_stream| {
                let count = count.clone();
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    let _guard = Active(count);
                    std::future::pending::<()>().await;
                }
            },
        )
        .await
        .unwrap();
        let address = listener.addresses[0];
        let mut clients = Vec::new();
        for _ in 0..MAX_CONNECTIONS + 4 {
            clients.push(TcpStream::connect(address).await.unwrap());
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while active.load(Ordering::SeqCst) < MAX_CONNECTIONS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(active.load(Ordering::SeqCst), MAX_CONNECTIONS);
        listener.shutdown().await;
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert!(TcpListener::bind(address).await.is_ok());
    }

    #[tokio::test]
    async fn per_connection_deadline_releases_idle_handlers_before_operation_deadline() {
        let active = Arc::new(AtomicUsize::new(0));
        let count = active.clone();
        let controls = ExecutionContext {
            deadline: aster_acme::solver::Deadline::At(
                std::time::Instant::now() + Duration::from_secs(15),
            ),
            ..execution()
        };
        let listener = Listener::bind(
            ListenerKind::Standalone,
            ([127, 0, 0, 1], 0).into(),
            &controls,
            move |_stream| {
                let count = count.clone();
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    let _guard = Active(count);
                    std::future::pending::<()>().await;
                }
            },
        )
        .await
        .unwrap();
        let _client = TcpStream::connect(listener.addresses[0]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while active.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(CONNECTION_TIMEOUT + Duration::from_millis(50)).await;
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert!(!listener.is_finished());
        listener.shutdown().await;
    }

    #[test]
    fn wildcard_addresses_expand_while_specific_addresses_stay_as_configured() {
        for wildcard in ["0.0.0.0:80", "[::]:80"] {
            let targets = bind_targets(wildcard.parse().unwrap());
            assert_eq!(targets.len(), 2);
            assert_eq!(targets[0].address, "0.0.0.0:80".parse().unwrap());
            assert!(!targets[0].v6_only);
            assert_eq!(targets[1].address, "[::]:80".parse().unwrap());
            assert!(targets[1].v6_only);
        }
        for specific in ["127.0.0.1:8080", "[::1]:8080"] {
            let targets = bind_targets(specific.parse().unwrap());
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].address, specific.parse::<SocketAddr>().unwrap());
            assert!(!targets[0].v6_only);
        }
    }

    #[tokio::test]
    async fn wildcard_bind_uses_prebound_sockets_with_the_resolved_port_on_both_stacks() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let mut sockets = [first, second].into_iter().map(Some);
        let targets = RefCell::new(Vec::new());
        let bound = bind_with("0.0.0.0:0".parse().unwrap(), |target| {
            targets.borrow_mut().push(target);
            Ok(sockets.next().unwrap().unwrap())
        })
        .unwrap();
        assert_eq!(bound.len(), 2);
        let targets = targets.into_inner();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].address, "0.0.0.0:0".parse().unwrap());
        assert_eq!(
            targets[1].address,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
        );
        assert!(targets[1].v6_only);
    }

    #[tokio::test]
    async fn specific_address_binds_once_unchanged() {
        let prebound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut sockets = Some(prebound);
        let targets = RefCell::new(Vec::new());
        let address: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let bound = bind_with(address, |target| {
            targets.borrow_mut().push(target);
            Ok(sockets.take().unwrap())
        })
        .unwrap();
        assert_eq!(bound.len(), 1);
        let targets = targets.into_inner();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].address, address);
        assert!(!targets[0].v6_only);
    }

    #[tokio::test]
    async fn wildcard_bind_fails_before_returning_when_either_stack_fails() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = first.local_addr().unwrap();
        let mut sockets = Some(first);
        let error = bind_with("0.0.0.0:0".parse().unwrap(), |target| {
            if target.address.is_ipv4() {
                Ok(sockets.take().unwrap())
            } else {
                Err(io::Error::new(io::ErrorKind::AddrInUse, "occupied"))
            }
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(error.to_string().contains("[::]:"));
        // The already-bound IPv4 socket was dropped with the failed bind.
        assert!(TcpListener::bind(address).await.is_ok());
    }

    #[tokio::test]
    async fn wildcard_bind_skips_an_unavailable_family_but_requires_one_stack() {
        for unavailable in [
            io::Error::from(io::ErrorKind::Unsupported),
            io::Error::from_raw_os_error(EAFNOSUPPORT),
            io::Error::from(io::ErrorKind::AddrNotAvailable),
        ] {
            let prebound = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut sockets = Some(prebound);
            let mut unavailable = Some(unavailable);
            let bound = bind_with("0.0.0.0:0".parse().unwrap(), |target| {
                if target.address.is_ipv4() {
                    Ok(sockets.take().unwrap())
                } else {
                    Err(unavailable.take().unwrap())
                }
            })
            .unwrap();
            assert_eq!(bound.len(), 1);
        }
        let error = bind_with("0.0.0.0:0".parse().unwrap(), |target| {
            Err(if target.address.is_ipv4() {
                io::Error::from_raw_os_error(EAFNOSUPPORT)
            } else {
                io::Error::from(io::ErrorKind::AddrNotAvailable)
            })
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[tokio::test]
    async fn wildcard_sockets_serve_both_loopback_families_and_pin_v6_only() {
        let listeners = bind_with("0.0.0.0:0".parse().unwrap(), open_socket).unwrap();
        let v4 = listeners
            .iter()
            .find(|listener| listener.local_addr().unwrap().is_ipv4())
            .unwrap();
        let port = v4.local_addr().unwrap().port();
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
        );
        let Some(v6) = listeners
            .iter()
            .find(|listener| listener.local_addr().unwrap().is_ipv6())
        else {
            return;
        };
        assert_eq!(v6.local_addr().unwrap().port(), port);
        assert!(SockRef::from(v6).only_v6().unwrap());
        if TcpListener::bind("[::1]:0").await.is_ok() {
            assert!(
                TcpStream::connect((Ipv6Addr::LOCALHOST, port))
                    .await
                    .is_ok()
            );
        }
    }

    #[tokio::test]
    async fn injected_listeners_all_accept_and_close_together() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = vec![first.local_addr().unwrap(), second.local_addr().unwrap()];
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        let listener = Listener::serve(
            addresses.clone(),
            vec![first, second],
            &execution(),
            move |stream| {
                let sender = sender.clone();
                async move {
                    drop(stream);
                    let _ = sender.send(());
                }
            },
        );
        for address in addresses {
            let _client = TcpStream::connect(address).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), received.recv())
                .await
                .unwrap()
                .unwrap();
        }
        listener.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rebind_succeeds_immediately_after_a_closed_connection() {
        use tokio::io::AsyncReadExt;
        let closed = Arc::new(tokio::sync::Notify::new());
        let handler_closed = closed.clone();
        let first = Listener::bind(
            ListenerKind::Standalone,
            ([127, 0, 0, 1], 0).into(),
            &execution(),
            move |stream| {
                let closed = handler_closed.clone();
                async move {
                    drop(stream);
                    closed.notify_one();
                }
            },
        )
        .await
        .unwrap();
        let address = first.addresses[0];
        let mut client = TcpStream::connect(address).await.unwrap();
        closed.notified().await;
        let mut byte = [0_u8; 1];
        let _ = client.read(&mut byte).await;
        drop(client);
        first.shutdown().await;
        // The closed connection is now in TIME_WAIT on the old listening port.
        let second = Listener::bind(
            ListenerKind::Standalone,
            address,
            &execution(),
            |_stream| async {},
        )
        .await
        .unwrap();
        assert_eq!(second.addresses, vec![address]);
        second.shutdown().await;
    }
}

#[cfg(test)]
mod accept_tests {
    #[test]
    fn transient_and_resource_errors_retry_but_fatal_errors_close() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
        ] {
            assert!(crate::commands::cert::validation::listener::retry_accept(
                &Error::from(kind)
            ));
        }
        for code in [23, 24, 10024, 10055] {
            assert!(crate::commands::cert::validation::listener::retry_accept(
                &Error::from_raw_os_error(code)
            ));
        }
        assert!(!crate::commands::cert::validation::listener::retry_accept(
            &Error::from(ErrorKind::InvalidInput)
        ));
    }
}
