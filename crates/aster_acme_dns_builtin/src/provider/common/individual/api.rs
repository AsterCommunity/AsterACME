//! Provider-neutral types and interface for individual DNS records.
use crate::provider::common::{individual::decision::Mark, native::invalid};
use aster_acme_dns::{
    CleanupStatus, DnsRecord, ProviderError,
    operation::{HttpRequest, HttpResponse, OperationError, RequestKind},
    routing::absolute_name,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::provider) struct Zone {
    pub id: String,
    pub name: String, // Absolute normalized owner.
}

impl Zone {
    pub(in crate::provider) fn new(id: String, name: &str) -> Result<Self, ProviderError> {
        if id.is_empty()
            || id.len() > 80
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(invalid(RequestKind::Read));
        }
        Ok(Self {
            id,
            name: absolute_name(name).map_err(|_| invalid(RequestKind::Read))?,
        })
    }

    pub(in crate::provider) fn relative<'a>(&self, owner: &'a str) -> Option<&'a str> {
        if owner == self.name {
            Some("@")
        } else {
            owner.strip_suffix(&self.name)?.strip_suffix('.')
        }
    }
}

pub(in crate::provider) struct Record {
    pub id: String,
    pub relative_name: String,
    pub kind: String,
    pub value: String,
    pub marker: Option<String>,
    pub ttl: u32,
    pub enabled: bool,
    pub default_line: bool,
}

pub(in crate::provider) struct Page<T> {
    pub entries: Vec<T>,
    pub total: u32,
}

/// Parses a response to a request the lifecycle sent for the vendor.
pub(in crate::provider) type Parse<A, T> = fn(&A, HttpResponse) -> Result<T, ProviderError>;

/// Where the publication marker lives on a record; the decision table carries the
/// after-create [`Remark`] as data.
pub(in crate::provider) type Marking<A> = Mark<Remark<A>>;

/// The separate request that sets the marker on an existing record.
pub(in crate::provider) struct Remark<A> {
    /// Build the request marking record `id` with `marker`.
    pub request: fn(&A, &str, &str) -> Result<HttpRequest, OperationError>,
    /// Check the vendor acknowledged the marker.
    pub parse: Parse<A, ()>,
}

// Function pointers are `Copy` whatever `A` is; a derive would demand `A: Copy`.
impl<A> Clone for Remark<A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A> Copy for Remark<A> {}

impl<A> std::fmt::Debug for Remark<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Remark")
    }
}

/// What a vendor's create request needs from the zone. The lifecycle only stores it.
pub(in crate::provider) enum BeforeCreate<A: IndividualApi> {
    /// Nothing to read; the vendor already has the facts.
    #[cfg_attr(
        not(any(test, feature = "cloudflare", feature = "tencent_cloud")),
        expect(dead_code, reason = "Alibaba Cloud DNS alone reads the zone first")
    )]
    Ready(A::ZoneFacts),
    /// One zone-level read; `parse` turns its response into the facts.
    #[cfg_attr(
        not(any(test, feature = "aliyun")),
        expect(dead_code, reason = "only Alibaba Cloud DNS reads the zone first")
    )]
    ReadZone {
        request: HttpRequest,
        parse: fn(&A, HttpResponse, &Zone) -> Result<A::ZoneFacts, ProviderError>,
    },
}

/// How the zone containing the publication owner is found.
pub(in crate::provider) enum ZoneSource<A> {
    /// List every zone and take the longest containing one.
    #[cfg_attr(
        not(any(test, feature = "aliyun", feature = "tencent_cloud")),
        expect(dead_code, reason = "only Alibaba Cloud DNS and DNSPod list zones")
    )]
    Discover(ZoneList<A>),
    /// Look each candidate name up exactly, from the full owner down to the second level.
    #[cfg_attr(
        not(feature = "cloudflare"),
        expect(dead_code, reason = "only Cloudflare looks zones up by name")
    )]
    ByName(ZoneLookup<A>),
    /// Read the one configured zone and check it contains the owner.
    #[cfg_attr(
        not(feature = "cloudflare"),
        expect(dead_code, reason = "only Cloudflare pins a configured zone")
    )]
    Pinned {
        request: HttpRequest,
        parse: Parse<A, Zone>,
    },
}

/// Paged listing of every zone the credentials can see.
pub(in crate::provider) struct ZoneList<A> {
    /// Build the request for one 1-based page.
    pub request: fn(&A, u32) -> Result<HttpRequest, OperationError>,
    /// Decode one page; the argument is the page that was requested.
    pub parse: fn(&A, HttpResponse, u32) -> Result<Page<Zone>, ProviderError>,
}

/// Exact lookup of one candidate zone name.
pub(in crate::provider) struct ZoneLookup<A> {
    /// Build the lookup for an absolute candidate name.
    pub request: fn(&A, &str) -> Result<HttpRequest, OperationError>,
    /// Every zone the answer lists; the lifecycle checks count and name.
    pub parse: Parse<A, Vec<Zone>>,
}

/// Request builders (`zone_source`, `before_create`, `list`, `inspect`, `create`,
/// `delete` and the request functions of the capability values) fail only in three ways:
///
/// - **Configuration** the user can fix: refused when the backend is configured, or as
///   `LocalFailure::Configuration` (`invalid_request`) when the operation starts; never
///   while a request is built.
/// - **Saved state** that cannot be used: a saved zone or record ID, in the checkpoint or
///   the cleanup receipt, is checked once, by [`IndividualApi::valid_zone_id`] and
///   [`IndividualApi::valid_record_id`], when the operation starts. Parsing such a
///   checked value again, or encoding a request structure of our own, cannot fail, so a
///   failure is `OperationError::Invariant`.
/// - **Local runtime**: the host's random source is unavailable, as
///   `LocalFailure::Runtime` (`internal_error`).
///
/// The host runner reports local failures and invariants with side effect `unknown` once
/// the publication may already have written DNS, `none` otherwise. Every write request is
/// built before its intent is saved, so none of these leaves a saved intent that blocks
/// the publication.
pub(in crate::provider) trait IndividualApi: Send + Sync + Sized {
    /// Marker prefix; the marker is the prefix followed by the publication ID.
    const MARKER_PREFIX: &'static str;
    /// Longest marker the vendor's note field accepts, in bytes.
    const MARKER_MAX: usize;
    /// Entries requested per zone or record page.
    const PAGE_SIZE: u32;
    /// What `create` needs from the zone; opaque to the lifecycle.
    type ZoneFacts: Send + Sync;
    /// Whether `id` has the vendor's record ID shape; saved IDs are checked once with it.
    fn valid_record_id(id: &str) -> bool;
    /// Whether `id` has the vendor's zone ID shape; saved IDs are checked once with it.
    fn valid_zone_id(id: &str) -> bool;
    fn marking(&self) -> Marking<Self>;
    fn zone_source(&self) -> Result<ZoneSource<Self>, OperationError>;
    /// Called once per operation, right before the first create request is built.
    fn before_create(&self, zone: &Zone) -> Result<BeforeCreate<Self>, OperationError>;
    fn list(&self, zone: &Zone, relative: &str, page: u32) -> Result<HttpRequest, OperationError>;
    fn records(
        &self,
        response: HttpResponse,
        zone: &Zone,
        page: u32,
    ) -> Result<Page<Record>, ProviderError>;
    fn inspect(&self, zone: &Zone, id: &str) -> Result<HttpRequest, OperationError>;
    fn inspected(
        &self,
        response: HttpResponse,
        zone: &Zone,
    ) -> Result<Option<Record>, ProviderError>;
    fn create(
        &self,
        zone: &Zone,
        relative: &str,
        record: &DnsRecord,
        marker: &str,
        facts: &Self::ZoneFacts,
    ) -> Result<HttpRequest, OperationError>;
    fn created(&self, response: HttpResponse) -> Result<String, ProviderError>;
    fn delete(&self, zone: &Zone, id: &str) -> Result<HttpRequest, OperationError>;
    fn deleted(&self, response: HttpResponse, id: &str) -> Result<CleanupStatus, ProviderError>;
}

/// Decimal record IDs as issued by Alibaba Cloud DNS.
#[cfg(any(feature = "aliyun", test))]
pub(in crate::provider) fn decimal_id(id: &str) -> bool {
    id.len() <= 24
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.as_bytes().first().is_some_and(|b| *b != b'0')
}
