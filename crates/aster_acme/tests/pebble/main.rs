//! Local ACME-server end-to-end tests against
//! [Pebble](https://github.com/letsencrypt/pebble), the Let's Encrypt test CA.
//!
//! These tests provide the protocol-interaction evidence layer between the
//! in-process loopback mocks and the real staging CA: directory discovery over
//! real TLS, account registration, order creation, challenge triggering,
//! finalization, certificate download and failure paths such as badNonce
//! rejection, authorization reuse, revocation, ARI, key rollover, EAB and
//! renewal admission/retry recovery.
//!
//! They compile only under the `test-support` feature and need Docker.
//! The transport trusts Pebble's TLS certificate through
//! [`HttpPool::testing_with_trusted_certificates`]; certificate and hostname
//! verification stays fully enabled.

mod authz_reuse;
mod certificates;
mod eab;
mod harness;
mod issuance;
mod key_rollover;
mod nonce_rejection;
mod renewal;
mod renewal_info;
mod revocation;
mod stores;
