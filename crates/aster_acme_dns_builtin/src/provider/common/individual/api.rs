//! Provider-neutral types and interface for individual DNS records.
use crate::provider::common::native::invalid;
use aster_acme_dns::{
    CleanupStatus, DnsRecord, ProviderError,
    operation::{HttpRequest, HttpResponse, RequestKind},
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

/// Where the publication marker lives on a record.
pub(in crate::provider) enum Marking<'a> {
    /// The create request carries the marker.
    #[cfg_attr(
        not(any(test, feature = "cloudflare", feature = "tencent_cloud")),
        expect(dead_code, reason = "Alibaba Cloud DNS alone marks after create")
    )]
    Inline,
    /// The marker is set by a separate request after the record exists.
    #[cfg_attr(
        not(feature = "aliyun"),
        expect(dead_code, reason = "only Alibaba Cloud DNS marks after create")
    )]
    AfterCreate(&'a dyn RemarkApi),
}

/// Lower TTL bound passed to [`IndividualApi::create`].
pub(in crate::provider) enum MinimumTtl<'a> {
    /// The vendor's create request applies its own documented range.
    #[cfg_attr(
        not(any(test, feature = "cloudflare", feature = "tencent_cloud")),
        expect(dead_code, reason = "Alibaba Cloud DNS alone reads a per-zone bound")
    )]
    Documented,
    /// The bound depends on the zone's plan; read it once per operation.
    #[cfg_attr(
        not(feature = "aliyun"),
        expect(dead_code, reason = "only Alibaba Cloud DNS has per-zone TTL bounds")
    )]
    PerZone(&'a dyn ZoneTtlApi),
}

/// How the zone containing the publication owner is found.
pub(in crate::provider) enum ZoneSource<'a> {
    /// List every zone and take the longest containing one.
    Discover,
    /// Read the one configured zone and check it contains the owner.
    #[cfg_attr(
        not(feature = "cloudflare"),
        expect(dead_code, reason = "only Cloudflare pins a configured zone")
    )]
    Pinned(&'a dyn PinnedZoneApi),
}

pub(in crate::provider) trait RemarkApi: Send + Sync {
    fn set_remark(&self, id: &str, marker: &str) -> Result<HttpRequest, ProviderError>;
    fn remarked(&self, response: HttpResponse) -> Result<(), ProviderError>;
}

pub(in crate::provider) trait ZoneTtlApi: Send + Sync {
    fn zone_ttl(&self, zone: &Zone) -> Result<HttpRequest, ProviderError>;
    fn minimum_ttl(&self, response: HttpResponse, zone: &Zone) -> Result<u32, ProviderError>;
}

pub(in crate::provider) trait PinnedZoneApi: Send + Sync {
    fn pinned(&self) -> Result<HttpRequest, ProviderError>;
    fn pinned_zone(&self, response: HttpResponse) -> Result<Zone, ProviderError>;
}

pub(in crate::provider) trait IndividualApi: Send + Sync {
    /// Marker prefix; the marker is the prefix followed by the publication ID.
    const MARKER_PREFIX: &'static str;
    /// Longest marker the vendor's note field accepts, in bytes.
    const MARKER_MAX: usize;
    /// Entries requested per zone or record page.
    const PAGE_SIZE: u32;
    /// Whether `id` has the vendor's record ID shape.
    fn valid_record_id(id: &str) -> bool;
    fn marking(&self) -> Marking<'_>;
    fn minimum_ttl(&self) -> MinimumTtl<'_>;
    fn zone_source(&self) -> ZoneSource<'_>;
    fn discover(&self, page: u32) -> Result<HttpRequest, ProviderError>;
    fn zones(&self, response: HttpResponse, page: u32) -> Result<Page<Zone>, ProviderError>;
    fn list(&self, zone: &Zone, relative: &str, page: u32) -> Result<HttpRequest, ProviderError>;
    fn records(
        &self,
        response: HttpResponse,
        zone: &Zone,
        page: u32,
    ) -> Result<Page<Record>, ProviderError>;
    fn inspect(&self, zone: &Zone, id: &str) -> Result<HttpRequest, ProviderError>;
    fn inspected(
        &self,
        response: HttpResponse,
        zone: &Zone,
    ) -> Result<Option<Record>, ProviderError>;
    /// `minimum_ttl` is the zone's bound read through [`MinimumTtl::PerZone`].
    fn create(
        &self,
        zone: &Zone,
        relative: &str,
        record: &DnsRecord,
        marker: &str,
        minimum_ttl: Option<u32>,
    ) -> Result<HttpRequest, ProviderError>;
    fn created(&self, response: HttpResponse) -> Result<String, ProviderError>;
    fn delete(&self, zone: &Zone, id: &str) -> Result<HttpRequest, ProviderError>;
    fn deleted(&self, response: HttpResponse, id: &str) -> Result<CleanupStatus, ProviderError>;
}

/// Decimal record IDs as issued by Alibaba Cloud DNS and `DNSPod`.
#[cfg(any(feature = "aliyun", feature = "tencent_cloud", test))]
pub(in crate::provider) fn decimal_id(id: &str) -> bool {
    id.len() <= 24
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.as_bytes().first().is_some_and(|b| *b != b'0')
}
