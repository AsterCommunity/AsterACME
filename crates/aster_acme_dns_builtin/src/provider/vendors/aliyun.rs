//! Alibaba Cloud DNS RPC, API version 2015-01-09, signed with ACS3.
//!
//! API reference: <https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-overview>
//! ACS3 (V3) request structure and signing:
//! <https://help.aliyun.com/zh/sdk/product-overview/v3-request-structure-and-signature>
use crate::provider::common::{
    individual::{
        api::{
            BeforeCreate, IndividualApi, Marking, Page, Record, Remark, Zone, ZoneList, ZoneSource,
            decimal_id,
        },
        lifecycle::IndividualFactory,
    },
    native::{
        ApiErrorDetails, api_error, decode, invalid, safe_provider_code, safe_request_id, settings,
    },
    rpc::{canonical_query, hex, hmac256, key_field, sha256, validate_keys},
};
use aster_acme_dns::{
    CleanupStatus, DnsRecord, ProviderError, ProviderErrorCode, RequestedTtl,
    backend::{
        BackendDescriptor, BackendImplementation, BackendRegistration, BackendSettings, Configured,
        DnsBackend, MutationModel,
    },
    operation::{HttpMethod, HttpRequest, HttpResponse, LocalFailure, OperationError, RequestKind},
    routing::absolute_name,
};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use time::OffsetDateTime;
use zeroize::ZeroizeOnDrop;

/// Backend identifier under which the Alibaba Cloud DNS provider registers.
pub const BACKEND_ID: &str = "com.astercosm.acme.dns.aliyun";
const HOST: &str = "alidns.aliyuncs.com";
const VERSION: &str = "2015-01-09";
const MAX_TTL: u32 = 86400;

/// The zone's own lower TTL bound, which depends on its plan.
pub(super) struct ZoneLimits {
    pub(super) min_ttl: u32,
}

/// Alibaba Cloud DNS's TTL rule, and the only place it lives. `AddDomainRecord`'s `TTL` is
/// optional (default 600 seconds), so the DNS service's default omits it. Requested
/// values are clamped to the zone's `MinTtl` from `DescribeDomainInfo` and the public
/// maximum of 86400.
/// <https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-adddomainrecord>
/// <https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-describedomaininfo>
pub(super) fn request_ttl(ttl: RequestedTtl, zone: &ZoneLimits) -> Option<u32> {
    ttl.seconds().map(|ttl| ttl.clamp(zone.min_ttl, MAX_TTL))
}

const PAGE_SIZE: u32 = 100;

aster_forge_macros::str_enum! {
    /// Alibaba Cloud DNS API action names, sent verbatim as `x-acs-action`.
    enum AliyunAction {
        DescribeDomains => "DescribeDomains",
        DescribeDomainInfo => "DescribeDomainInfo",
        DescribeDomainRecords => "DescribeDomainRecords",
        DescribeDomainRecordInfo => "DescribeDomainRecordInfo",
        AddDomainRecord => "AddDomainRecord",
        UpdateDomainRecordRemark => "UpdateDomainRecordRemark",
        DeleteDomainRecord => "DeleteDomainRecord",
    }
}

const FIELDS: &[aster_acme_dns::backend::ConfigField] = &[
    key_field("access_key_id", "Alibaba Cloud AccessKey ID"),
    key_field("access_key_secret", "Alibaba Cloud AccessKey secret"),
];

#[linkme::distributed_slice(aster_acme_dns::backend::BACKENDS)]
static REGISTRATION: BackendRegistration = BackendRegistration {
    create: || Arc::new(AliyunBackend),
};

/// Alibaba Cloud DNS backend over the ACS3-signed 2015-01-09 RPC API.
pub struct AliyunBackend;

/// Fills a buffer from a random source; the host's source in production.
type RandomFill = fn(&mut [u8]) -> Result<(), aws_lc_rs::error::Unspecified>;

#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Keys {
    access_key_id: String,
    access_key_secret: String,
    /// Where request nonces come from; never part of the settings.
    #[serde(skip, default = "host_random")]
    #[zeroize(skip)]
    random: RandomFill,
}

const fn host_random() -> RandomFill {
    aws_lc_rs::rand::fill
}

impl DnsBackend for AliyunBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: BACKEND_ID,
            label: "Alibaba Cloud DNS",
            config_version: 1,
            mutation_model: MutationModel::IndividualRecords,
            fields: FIELDS,
        }
    }

    fn configure(&self, config: &BackendSettings) -> Result<Configured, ProviderError> {
        let keys: Keys = settings(config)?;
        validate_keys(&keys.access_key_id, &keys.access_key_secret)?;
        Ok(Configured {
            binding: "alidns-public".into(),
            implementation: BackendImplementation::Native(Arc::new(IndividualFactory(Arc::new(
                keys,
            )))),
        })
    }
}

impl Keys {
    fn request(
        &self,
        action: AliyunAction,
        parameters: &[(&str, &str)],
        kind: RequestKind,
    ) -> Result<HttpRequest, OperationError> {
        Ok(self.signed(
            action,
            parameters,
            &acs3_date(OffsetDateTime::now_utc()),
            &hex(&nonce(self.random)?),
            kind,
        ))
    }

    fn signed(
        &self,
        action: AliyunAction,
        parameters: &[(&str, &str)],
        date: &str,
        nonce: &str,
        kind: RequestKind,
    ) -> HttpRequest {
        // ACS3 canonical queries percent-encode everything outside the RFC 3986
        // unreserved set, then sort by encoded name and value.
        let query = canonical_query(parameters);
        let payload = sha256(b"");
        let signed =
            "host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version";
        let canonical = format!(
            "GET\n/\n{query}\nhost:{HOST}\nx-acs-action:{}\nx-acs-content-sha256:{payload}\nx-acs-date:{date}\nx-acs-signature-nonce:{nonce}\nx-acs-version:{VERSION}\n\n{signed}\n{payload}",
            action.as_str()
        );
        let to_sign = format!("ACS3-HMAC-SHA256\n{}", sha256(canonical.as_bytes()));
        let signature =
            hex(hmac256(self.access_key_secret.as_bytes(), to_sign.as_bytes()).as_ref());
        HttpRequest {
            operation: Some(action.as_str().into()),
            method: HttpMethod::Get,
            url: format!("https://{HOST}/?{query}"),
            headers: vec![
                ("host".into(), HOST.into()),
                ("accept".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
                ("x-acs-action".into(), action.as_str().into()),
                ("x-acs-content-sha256".into(), payload),
                ("x-acs-date".into(), date.into()),
                ("x-acs-signature-nonce".into(), nonce.into()),
                ("x-acs-version".into(), VERSION.into()),
                (
                    "authorization".into(),
                    format!(
                        "ACS3-HMAC-SHA256 Credential={},SignedHeaders={signed},Signature={signature}",
                        self.access_key_id
                    ),
                ),
            ],
            body: Vec::new(),
            kind,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ListedZone {
    domain_id: String,
    domain_name: String,
    #[serde(default)]
    puny_code: String,
}

impl ListedZone {
    fn zone(self) -> Result<Zone, ProviderError> {
        let name = if self.puny_code.is_empty() {
            &self.domain_name
        } else {
            &self.puny_code
        };
        Zone::new(self.domain_id, name)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DomainInfo {
    #[serde(flatten)]
    zone: ListedZone,
    min_ttl: u32,
}

#[derive(Deserialize)]
enum RecordStatus {
    #[serde(alias = "ENABLE")]
    Enable,
    #[serde(alias = "DISABLE")]
    Disable,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AliRecord {
    record_id: String,
    domain_name: String,
    #[serde(default)]
    puny_code: String,
    #[serde(rename = "RR")]
    rr: String,
    #[serde(rename = "Type")]
    kind: String,
    value: String,
    #[serde(rename = "TTL")]
    ttl: u32,
    status: RecordStatus,
    line: String,
    #[serde(rename = "Remark")]
    remark: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RecordInfo {
    #[serde(flatten)]
    record: AliRecord,
    // The live API can omit DomainId even though DescribeDomainRecordInfo lists it.
    // <https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-describedomainrecordinfo>
    domain_id: Option<String>,
}

impl AliRecord {
    fn into_record(self, zone: &Zone) -> Result<Record, ProviderError> {
        let name = if self.puny_code.is_empty() {
            &self.domain_name
        } else {
            &self.puny_code
        };
        let name = absolute_name(name).map_err(|_| invalid(RequestKind::Read))?;
        if zone.name != name {
            return Err(invalid(RequestKind::Read));
        }
        Ok(Record {
            id: self.record_id,
            relative_name: self.rr,
            kind: self.kind,
            value: self.value,
            ttl: self.ttl,
            marker: self.remark,
            enabled: matches!(self.status, RecordStatus::Enable),
            // AddDomainRecord's `Line` defaults to `default` ("解析线路，默认为 default").
            // <https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-adddomainrecord>
            default_line: self.line == "default",
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Pagination {
    total_count: u32,
    page_number: u32,
    page_size: u32,
}

impl Pagination {
    fn total(&self, page: u32) -> Result<u32, ProviderError> {
        if self.page_number != page || self.page_size != PAGE_SIZE {
            return Err(invalid(RequestKind::Read));
        }
        Ok(self.total_count)
    }
}

/// `x-acs-date`: RFC 3339 UTC to the second. Writing the fields directly cannot fail.
/// <https://help.aliyun.com/zh/sdk/product-overview/v3-request-structure-and-signature>
fn acs3_date(now: OffsetDateTime) -> String {
    let now = now.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// A fresh ACS3 nonce. The random source failing is a local runtime failure: nothing was
/// sent, and the user cannot fix it in the configuration.
fn nonce(random: RandomFill) -> Result<[u8; 16], OperationError> {
    let mut nonce = [0; 16];
    random(&mut nonce).map_err(|_| {
        OperationError::Local(LocalFailure::Runtime(
            "the local random source is unavailable",
        ))
    })?;
    Ok(nonce)
}

impl IndividualApi for Keys {
    const MARKER_PREFIX: &'static str = "acme-";
    // The record management guide caps record remarks at 50 characters ("备注信息输入字符
    // 上限 50 个字符"); the UpdateDomainRecordRemark page states no limit of its own.
    // <https://help.aliyun.com/zh/dns/pubz-manage-resolution-records>
    const MARKER_MAX: usize = 50;
    const PAGE_SIZE: u32 = PAGE_SIZE;

    fn valid_record_id(id: &str) -> bool {
        decimal_id(id)
    }

    // `DomainId` is an opaque string; the shared zone ID shape is the only rule.
    // <https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-describedomains>
    fn valid_zone_id(_: &str) -> bool {
        true
    }

    type ZoneFacts = ZoneLimits;

    fn marking(&self) -> Marking<Self> {
        // AddDomainRecord takes no remark parameter, so the marker is set afterwards.
        // <https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-adddomainrecord>
        Marking::AfterCreate(Remark {
            request: Self::set_remark,
            parse: |_, response| Self::remarked(&response),
        })
    }

    fn zone_source(&self) -> Result<ZoneSource<Self>, OperationError> {
        Ok(ZoneSource::Discover(ZoneList {
            request: Self::discover,
            parse: |_, response, page| Self::zones(&response, page),
        }))
    }

    fn before_create(&self, zone: &Zone) -> Result<BeforeCreate<Self>, OperationError> {
        Ok(BeforeCreate::ReadZone {
            request: self.request(
                AliyunAction::DescribeDomainInfo,
                &[
                    ("DomainName", zone.name.trim_end_matches('.')),
                    ("NeedDetailAttributes", "true"),
                ],
                RequestKind::Read,
            )?,
            parse: |_, response, zone| Self::zone_limits(&response, zone),
        })
    }

    fn list(&self, zone: &Zone, relative: &str, page: u32) -> Result<HttpRequest, OperationError> {
        self.request(
            AliyunAction::DescribeDomainRecords,
            &[
                ("DomainName", zone.name.trim_end_matches('.')),
                ("RRKeyWord", relative),
                ("Type", "TXT"),
                ("SearchMode", "COMBINATION"),
                ("PageNumber", &page.to_string()),
                ("PageSize", &PAGE_SIZE.to_string()),
            ],
            RequestKind::Read,
        )
    }

    fn records(
        &self,
        response: HttpResponse,
        zone: &Zone,
        page: u32,
    ) -> Result<Page<Record>, ProviderError> {
        #[derive(Deserialize)]
        struct Records {
            #[serde(rename = "Record")]
            entries: Vec<AliRecord>,
        }
        #[derive(Deserialize)]
        struct Listing {
            #[serde(flatten)]
            pagination: Pagination,
            #[serde(rename = "DomainRecords")]
            records: Records,
        }
        let body: Listing = decode(payload(&response, RequestKind::Read)?, RequestKind::Read)?;
        Ok(Page {
            total: body.pagination.total(page)?,
            entries: body
                .records
                .entries
                .into_iter()
                .map(|record| record.into_record(zone))
                .collect::<Result<_, _>>()?,
        })
    }

    fn inspect(&self, _: &Zone, id: &str) -> Result<HttpRequest, OperationError> {
        self.request(
            AliyunAction::DescribeDomainRecordInfo,
            &[("RecordId", id)],
            RequestKind::Read,
        )
    }

    fn inspected(
        &self,
        response: HttpResponse,
        zone: &Zone,
    ) -> Result<Option<Record>, ProviderError> {
        if missing(&response) {
            return Ok(None);
        }
        let body: RecordInfo = decode(payload(&response, RequestKind::Read)?, RequestKind::Read)?;
        if body.domain_id.as_ref().is_some_and(|id| id != &zone.id) {
            return Err(invalid(RequestKind::Read));
        }
        body.record.into_record(zone).map(Some)
    }

    fn create(
        &self,
        zone: &Zone,
        relative: &str,
        record: &DnsRecord,
        _: &str,
        limits: &ZoneLimits,
    ) -> Result<HttpRequest, OperationError> {
        let ttl = request_ttl(record.ttl_seconds, limits).map(|ttl| ttl.to_string());
        let mut parameters = vec![
            ("DomainName", zone.name.trim_end_matches('.')),
            ("RR", relative),
            ("Type", "TXT"),
            ("Value", record.value.as_str()),
            ("Line", "default"),
        ];
        if let Some(ttl) = &ttl {
            parameters.push(("TTL", ttl));
        }
        self.request(
            AliyunAction::AddDomainRecord,
            &parameters,
            RequestKind::Mutation,
        )
    }

    fn created(&self, response: HttpResponse) -> Result<String, ProviderError> {
        record_id(&response)
    }

    fn delete(&self, _: &Zone, id: &str) -> Result<HttpRequest, OperationError> {
        self.request(
            AliyunAction::DeleteDomainRecord,
            &[("RecordId", id)],
            RequestKind::Mutation,
        )
    }

    fn deleted(&self, response: HttpResponse, id: &str) -> Result<CleanupStatus, ProviderError> {
        if missing(&response) {
            return Ok(CleanupStatus::AlreadyAbsent);
        }
        if record_id(&response)? != id {
            return Err(invalid(RequestKind::Mutation));
        }
        Ok(CleanupStatus::Removed)
    }
}

impl Keys {
    fn discover(&self, page: u32) -> Result<HttpRequest, OperationError> {
        self.request(
            AliyunAction::DescribeDomains,
            &[
                ("PageNumber", &page.to_string()),
                ("PageSize", &PAGE_SIZE.to_string()),
            ],
            RequestKind::Read,
        )
    }

    fn zones(response: &HttpResponse, page: u32) -> Result<Page<Zone>, ProviderError> {
        #[derive(Deserialize)]
        struct Zones {
            #[serde(rename = "Domain")]
            entries: Vec<ListedZone>,
        }
        #[derive(Deserialize)]
        struct Listing {
            #[serde(flatten)]
            pagination: Pagination,
            #[serde(rename = "Domains")]
            domains: Zones,
        }
        let body: Listing = decode(payload(response, RequestKind::Read)?, RequestKind::Read)?;
        Ok(Page {
            total: body.pagination.total(page)?,
            entries: body
                .domains
                .entries
                .into_iter()
                .map(ListedZone::zone)
                .collect::<Result<_, _>>()?,
        })
    }

    fn set_remark(&self, id: &str, marker: &str) -> Result<HttpRequest, OperationError> {
        self.request(
            AliyunAction::UpdateDomainRecordRemark,
            &[("RecordId", id), ("Remark", marker)],
            RequestKind::Mutation,
        )
    }

    fn remarked(response: &HttpResponse) -> Result<(), ProviderError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct UpdatedRemark {
            request_id: String,
        }
        let result: UpdatedRemark = decode(
            payload(response, RequestKind::Mutation)?,
            RequestKind::Mutation,
        )?;
        if result.request_id.is_empty() {
            return Err(invalid(RequestKind::Mutation));
        }
        Ok(())
    }

    fn zone_limits(response: &HttpResponse, zone: &Zone) -> Result<ZoneLimits, ProviderError> {
        let observed: DomainInfo =
            decode(payload(response, RequestKind::Read)?, RequestKind::Read)?;
        if observed.zone.zone()? != *zone || !(1..=MAX_TTL).contains(&observed.min_ttl) {
            return Err(invalid(RequestKind::Read));
        }
        Ok(ZoneLimits {
            min_ttl: observed.min_ttl,
        })
    }
}

fn record_id(response: &HttpResponse) -> Result<String, ProviderError> {
    let body = payload(response, RequestKind::Mutation)?;
    body["RecordId"]
        .as_str()
        .filter(|id| decimal_id(id))
        .map(str::to_owned)
        .ok_or_else(|| invalid(RequestKind::Mutation))
}

/// The record is gone: `InvalidRR.NoExist` (400, "您操作的解析记录已经不存在") is on the
/// public error-code list; `InvalidRecordId.NotFound` is not, and is kept from live
/// DescribeDomainRecordInfo/DeleteDomainRecord answers.
/// <https://help.aliyun.com/document_detail/2355841.html>
fn missing(response: &HttpResponse) -> bool {
    matches!(response.status, 400 | 404)
        && serde_json::from_slice::<Value>(&response.body).is_ok_and(|body| {
            matches!(
                body["Code"].as_str(),
                Some("InvalidRecordId.NotFound" | "InvalidRR.NoExist")
            )
        })
}

fn payload(response: &HttpResponse, kind: RequestKind) -> Result<Value, ProviderError> {
    let body = serde_json::from_slice::<Value>(&response.body);
    let api_error_body = serde_json::from_slice::<AliyunErrorBody>(&response.body).ok();
    let code = api_error_body
        .as_ref()
        .and_then(|error| error.code.as_deref());
    if response.status == 200 && code.is_none() {
        return body.map_err(|_| invalid(kind));
    }
    let request_id = api_error_body
        .as_ref()
        .and_then(|error| error.request_id.as_deref())
        .and_then(|id| safe_request_id(id, 16));
    Err(api_error(
        response,
        kind,
        ApiErrorDetails {
            classification: classify(code),
            // Documented common error codes shorter than the generic 16-byte floor.
            // <https://api.aliyun.com/document/Alidns/2015-01-09/errorCode>
            provider_code: code.and_then(|code| {
                safe_provider_code(
                    code,
                    &[
                        "MissingParameter",
                        "InvalidParameter",
                        "RequestLimitExceeded",
                    ],
                )
            }),
            request_id,
        },
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AliyunErrorBody {
    code: Option<String>,
    request_id: Option<String>,
}

/// Error codes that prove the request was refused. Record codes (`DomainRecordDuplicate`,
/// `DomainRecordConflict`, `InvalidDomainName.NoExist`, the `Invalid*` parameter codes) come
/// from the Alidns error-code list; `Throttling.*`, `InvalidAccessKeyId.NotFound`,
/// `SignatureDoesNotMatch`, `InvalidSecurityToken.Expired` and `Forbidden.*` are the
/// `OpenAPI` gateway's common codes.
/// <https://help.aliyun.com/document_detail/2355841.html>
/// <https://api.aliyun.com/document/Alidns/2015-01-09/errorCode>
fn classify(code: Option<&str>) -> Option<(ProviderErrorCode, &'static str)> {
    use ProviderErrorCode::{
        AuthenticationFailed, AuthorizationDenied, InvalidRequest, RateLimited, RecordConflict,
        ZoneNotFound,
    };
    Some(match code? {
        "Throttling" | "Throttling.User" | "Throttling.Api" | "Throttling.System" => {
            (RateLimited, "Throttling")
        }
        "InvalidAccessKeyId.NotFound"
        | "SignatureDoesNotMatch"
        | "InvalidSecurityToken.Expired" => (AuthenticationFailed, "AuthenticationFailed"),
        "Forbidden.RAM" | "Forbidden.AccessDenied" | "Forbidden.NoPermission" => {
            (AuthorizationDenied, "AccessDenied")
        }
        "InvalidDomainName.NoExist" => (ZoneNotFound, "InvalidDomainName.NoExist"),
        "InvalidParameterValue" | "InvalidParameter" => (InvalidRequest, "InvalidParameter"),
        "DomainRecordDuplicate" | "DomainRecordConflict" => {
            (RecordConflict, "DomainRecordConflict")
        }
        "InvalidRR" | "InvalidValue" | "InvalidType" | "InvalidTTL" | "InvalidLine" => {
            (InvalidRequest, "InvalidRecordParameter")
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
