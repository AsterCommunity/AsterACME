//! Tencent Cloud `DNSPod` API 2021-03-23 using TC3-HMAC-SHA256.
//!
//! `DNSPod` API 3.0 reference: <https://docs.dnspod.cn/api/api3>
//! TC3-HMAC-SHA256 signing: <https://cloud.tencent.com/document/product/213/30654>
use crate::provider::common::{
    individual::{
        api::{BeforeCreate, IndividualApi, Marking, Page, Record, Zone, ZoneList, ZoneSource},
        lifecycle::IndividualFactory,
    },
    marker::ASTERACME,
    native::{
        ApiErrorDetails, api_error, decode, invalid, safe_provider_code, safe_request_id, settings,
    },
    rpc::{hex, hmac256, key_field, sha256, validate_keys},
};
use aster_acme_dns::{
    CleanupStatus, DnsRecord, ProviderError, ProviderErrorCode, RequestedTtl,
    backend::{
        BackendDescriptor, BackendImplementation, BackendRegistration, BackendSettings, Configured,
        DnsBackend, MutationModel,
    },
    operation::{HttpMethod, HttpRequest, HttpResponse, OperationError, RequestKind},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use time::OffsetDateTime;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Backend identifier under which the Tencent Cloud `DNSPod` provider registers.
pub const BACKEND_ID: &str = "com.astercosm.acme.dns.tencent-cloud";
const HOST: &str = "dnspod.tencentcloudapi.com";
const SERVICE: &str = "dnspod";
const VERSION: &str = "2021-03-23";
// The default resolution line is named "默认" with line ID "0".
// <https://cloud.tencent.com/document/api/1427/56167>
const DEFAULT_LINE: &str = "0";

const PAGE_SIZE: u32 = 100;

aster_forge_macros::str_enum! {
    /// `DNSPod` API action names, sent verbatim as `X-TC-Action` (note `CreateTXTRecord`).
    enum DnsPodAction {
        DescribeDomainList => "DescribeDomainList",
        DescribeRecordList => "DescribeRecordList",
        DescribeRecord => "DescribeRecord",
        CreateTxtRecord => "CreateTXTRecord",
        DeleteRecord => "DeleteRecord",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DescribeDomainListRequest {
    offset: u32,
    limit: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DescribeRecordListRequest<'a> {
    domain: &'a str,
    domain_id: u64,
    sub_domain: &'a str,
    record_type: &'static str,
    offset: u32,
    limit: u32,
    error_on_empty: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DescribeRecordRequest<'a> {
    domain: &'a str,
    domain_id: u64,
    record_id: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DeleteRecordRequest<'a> {
    domain: &'a str,
    domain_id: u64,
    record_id: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CreateTxtRecordRequest<'a> {
    domain: &'a str,
    domain_id: u64,
    sub_domain: &'a str,
    record_line: &'static str,
    record_line_id: &'static str,
    value: &'a str,
    #[serde(rename = "TTL")]
    ttl: u32,
    status: &'static str,
    remark: &'a str,
}

const PLAN_SAFE_TTL: u32 = 600;
const MAX_TTL: u32 = 604_800;

/// `DNSPod`'s TTL rule, and the only place it lives. `CreateTXTRecord` accepts TTL
/// 1..=604800 with a plan-dependent minimum, and the official page does not state a
/// default for an omitted TTL, so a TTL is always sent:
/// <https://cloud.tencent.com/document/api/1427/112178>
/// For the DNS service's default this sends 600, a documented value every plan accepts:
/// 600 is the free plan's minimum and every other plan's minimum is lower; the 604800
/// maximum is the same for all plans. Requested values are clamped to 600..=604800 so
/// that they are accepted on every plan.
/// <https://docs.dnspod.com/dns/help-ttl-zh/> (free 600, professional 120, enterprise 60,
/// flagship 1)
/// <https://www.dnspod.cn/Products/DNS> (free 600, professional 60)
/// <https://docs.dnspod.cn/dns/old_package/> (legacy plans: free 600, others lower)
pub(super) fn request_ttl(ttl: RequestedTtl) -> u32 {
    ttl.seconds()
        .map_or(PLAN_SAFE_TTL, |ttl| ttl.clamp(PLAN_SAFE_TTL, MAX_TTL))
}

const FIELDS: &[aster_acme_dns::backend::ConfigField] = &[
    key_field("secret_id", "Tencent Cloud SecretID"),
    key_field("secret_key", "Tencent Cloud SecretKey"),
];

#[linkme::distributed_slice(aster_acme_dns::backend::BACKENDS)]
static REGISTRATION: BackendRegistration = BackendRegistration {
    create: || Arc::new(TencentCloudBackend),
};

/// Tencent Cloud `DNSPod` backend over the Tencent Cloud 2021-03-23 API.
pub struct TencentCloudBackend;

#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Keys {
    secret_id: String,
    secret_key: String,
}

impl DnsBackend for TencentCloudBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: BACKEND_ID,
            label: "Tencent Cloud DNSPod",
            config_version: 1,
            mutation_model: MutationModel::IndividualRecords,
            fields: FIELDS,
        }
    }

    fn configure(&self, config: &BackendSettings) -> Result<Configured, ProviderError> {
        let keys: Keys = settings(config)?;
        validate_keys(&keys.secret_id, &keys.secret_key)?;
        Ok(Configured {
            binding: "dnspod-public".into(),
            implementation: BackendImplementation::Native(Arc::new(IndividualFactory(Arc::new(
                keys,
            )))),
        })
    }
}

impl Keys {
    fn request(
        &self,
        action: DnsPodAction,
        body: &impl Serialize,
        kind: RequestKind,
    ) -> Result<HttpRequest, OperationError> {
        // Our own request structures always encode.
        let body = serde_json::to_vec(body)
            .map_err(|_| OperationError::Invariant("cannot encode DNSPod request"))?;
        let now = OffsetDateTime::now_utc();
        let timestamp = now.unix_timestamp();
        let authorization = self.authorization(HOST, SERVICE, action.as_str(), now, &body);
        Ok(HttpRequest {
            operation: Some(action.as_str().into()),
            method: HttpMethod::Post,
            url: format!("https://{HOST}/"),
            body,
            kind,
            headers: vec![
                ("host".into(), HOST.into()),
                (
                    "content-type".into(),
                    "application/json; charset=utf-8".into(),
                ),
                ("x-tc-action".into(), action.as_str().into()),
                ("x-tc-timestamp".into(), timestamp.to_string()),
                ("x-tc-version".into(), VERSION.into()),
                ("authorization".into(), authorization),
            ],
        })
    }

    fn authorization(
        &self,
        host: &str,
        service: &str,
        action: &str,
        now: OffsetDateTime,
        body: &[u8],
    ) -> String {
        // TC3-HMAC-SHA256 canonical request (step 1) and signing key chain
        // (steps 2-3) follow the v3 signing reference in the module docs; only
        // headers present in the canonical form are listed as signed.
        const SIGNED: &str = "content-type;host;x-tc-action";
        let timestamp = now.unix_timestamp();
        let date = now.date();
        let action = action.to_ascii_lowercase();
        let canonical = format!(
            "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{action}\n\n{SIGNED}\n{}",
            sha256(body)
        );
        let scope = format!("{date}/{service}/tc3_request");
        let to_sign = format!(
            "TC3-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
            sha256(canonical.as_bytes())
        );
        let key = Zeroizing::new(format!("TC3{}", self.secret_key));
        let date_key = hmac256(key.as_bytes(), date.to_string().as_bytes());
        let service_key = hmac256(date_key.as_ref(), service.as_bytes());
        let signing_key = hmac256(service_key.as_ref(), b"tc3_request");
        let signature = hex(hmac256(signing_key.as_ref(), to_sign.as_bytes()).as_ref());
        format!(
            "TC3-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={SIGNED}, Signature={signature}",
            self.secret_id
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ListedZone {
    domain_id: u64,
    name: String,
    #[serde(default)]
    punycode: String,
}

#[derive(Deserialize)]
struct ListedRecord {
    #[serde(rename = "RecordId")]
    id: u64,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "Remark")]
    remark: Option<String>,
    #[serde(rename = "TTL")]
    ttl: u32,
    #[serde(rename = "Status")]
    status: String,
    #[serde(rename = "LineId")]
    line_id: String,
}

#[derive(Deserialize)]
struct InspectedRecord {
    #[serde(rename = "DomainId")]
    domain_id: u64,
    #[serde(rename = "Id")]
    id: u64,
    #[serde(rename = "SubDomain")]
    name: String,
    #[serde(rename = "RecordType")]
    kind: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "Remark")]
    remark: Option<String>,
    #[serde(rename = "TTL")]
    ttl: u32,
    #[serde(rename = "Enabled")]
    enabled: u32,
    #[serde(rename = "RecordLineId")]
    line_id: String,
}

impl IndividualApi for Keys {
    const MARKER_PREFIX: &'static str = ASTERACME;
    // Remarks hold at most 200 characters ("备注过长（不能超过200个字）"); the
    // CreateTXTRecord page documents no limit of its own. The longest marker
    // ("asteracme-" plus a 128-byte publication ID) is 138 bytes, so this never binds.
    // <https://github.com/TencentCloud/tencentcloud-sdk-go/blob/55961e807203dd21d5f76bf6fb88b4404288daff/tencentcloud/dnspod/v20210323/errors.go#L569-L570>
    const MARKER_MAX: usize = 200;
    const PAGE_SIZE: u32 = PAGE_SIZE;

    // API 3.0 takes DomainId and RecordId as positive integers.
    // <https://cloud.tencent.com/document/api/1427/56166>
    fn valid_record_id(id: &str) -> bool {
        number(id).is_some()
    }

    fn valid_zone_id(id: &str) -> bool {
        number(id).is_some()
    }

    type ZoneFacts = ();

    fn marking(&self) -> Marking<Self> {
        Marking::Inline
    }

    fn zone_source(&self) -> Result<ZoneSource<Self>, OperationError> {
        Ok(ZoneSource::Discover(ZoneList {
            request: Self::discover,
            parse: |_, response, _| Self::zones(&response),
        }))
    }

    fn before_create(&self, _: &Zone) -> Result<BeforeCreate<Self>, OperationError> {
        Ok(BeforeCreate::Ready(()))
    }

    fn list(&self, zone: &Zone, relative: &str, page: u32) -> Result<HttpRequest, OperationError> {
        self.request(
            DnsPodAction::DescribeRecordList,
            &DescribeRecordListRequest {
                domain: zone.name.strip_suffix('.').unwrap_or(&zone.name),
                domain_id: saved_number(&zone.id)?,
                sub_domain: relative,
                record_type: "TXT",
                offset: (page - 1) * PAGE_SIZE,
                limit: PAGE_SIZE,
                // An empty listing is a normal answer, not ResourceNotFound.NoDataOfRecord.
                // <https://cloud.tencent.com/document/api/1427/56166>
                error_on_empty: "no",
            },
            RequestKind::Read,
        )
    }

    fn records(
        &self,
        response: HttpResponse,
        _: &Zone,
        _: u32,
    ) -> Result<Page<Record>, ProviderError> {
        #[derive(Deserialize)]
        struct Count {
            #[serde(rename = "TotalCount")]
            total: u32,
            #[serde(rename = "ListCount")]
            returned: usize,
        }
        #[derive(Deserialize)]
        struct Listing {
            #[serde(rename = "RecordCountInfo")]
            count: Count,
            #[serde(rename = "RecordList")]
            records: Vec<ListedRecord>,
        }
        let body: Listing = decode(payload(&response, RequestKind::Read)?, RequestKind::Read)?;
        if body.count.returned != body.records.len() {
            return Err(invalid(RequestKind::Read));
        }
        Ok(Page {
            total: body.count.total,
            entries: body
                .records
                .into_iter()
                .map(|record| Record {
                    id: record.id.to_string(),
                    relative_name: record.name,
                    kind: record.kind,
                    marker: record.remark,
                    ttl: record.ttl,
                    value: record.value,
                    enabled: record.status == "ENABLE",
                    default_line: record.line_id == DEFAULT_LINE,
                })
                .collect(),
        })
    }

    fn inspect(&self, zone: &Zone, id: &str) -> Result<HttpRequest, OperationError> {
        self.request(
            DnsPodAction::DescribeRecord,
            &DescribeRecordRequest {
                domain: zone.name.strip_suffix('.').unwrap_or(&zone.name),
                domain_id: saved_number(&zone.id)?,
                record_id: saved_number(id)?,
            },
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
        let mut body = payload(&response, RequestKind::Read)?;
        let record: InspectedRecord = decode(body["RecordInfo"].take(), RequestKind::Read)?;
        // Saved zone IDs are canonical decimals (`valid_zone_id`), so text comparison is exact.
        if record.domain_id.to_string() != zone.id {
            return Err(invalid(RequestKind::Read));
        }
        Ok(Some(Record {
            id: record.id.to_string(),
            relative_name: record.name,
            kind: record.kind,
            marker: record.remark,
            ttl: record.ttl,
            value: record.value,
            enabled: record.enabled == 1,
            default_line: record.line_id == DEFAULT_LINE,
        }))
    }

    fn create(
        &self,
        zone: &Zone,
        relative: &str,
        record: &DnsRecord,
        marker: &str,
        (): &(),
    ) -> Result<HttpRequest, OperationError> {
        self.request(
            DnsPodAction::CreateTxtRecord,
            &CreateTxtRecordRequest {
                domain: zone.name.strip_suffix('.').unwrap_or(&zone.name),
                domain_id: saved_number(&zone.id)?,
                sub_domain: relative,
                record_line: "默认",
                record_line_id: DEFAULT_LINE,
                value: &record.value,
                ttl: request_ttl(record.ttl_seconds),
                status: "ENABLE",
                remark: marker,
            },
            RequestKind::Mutation,
        )
    }

    fn created(&self, response: HttpResponse) -> Result<String, ProviderError> {
        let body = payload(&response, RequestKind::Mutation)?;
        body["RecordId"]
            .as_u64()
            .filter(|id| *id > 0)
            .map(|id| id.to_string())
            .ok_or_else(|| invalid(RequestKind::Mutation))
    }

    fn delete(&self, zone: &Zone, id: &str) -> Result<HttpRequest, OperationError> {
        self.request(
            DnsPodAction::DeleteRecord,
            &DeleteRecordRequest {
                domain: zone.name.strip_suffix('.').unwrap_or(&zone.name),
                domain_id: saved_number(&zone.id)?,
                record_id: saved_number(id)?,
            },
            RequestKind::Mutation,
        )
    }

    fn deleted(&self, response: HttpResponse, _: &str) -> Result<CleanupStatus, ProviderError> {
        if missing(&response) {
            return Ok(CleanupStatus::AlreadyAbsent);
        }
        payload(&response, RequestKind::Mutation)?;
        Ok(CleanupStatus::Removed)
    }
}

impl Keys {
    fn discover(&self, page: u32) -> Result<HttpRequest, OperationError> {
        self.request(
            DnsPodAction::DescribeDomainList,
            &DescribeDomainListRequest {
                offset: (page - 1) * PAGE_SIZE,
                limit: PAGE_SIZE,
            },
            RequestKind::Read,
        )
    }

    fn zones(response: &HttpResponse) -> Result<Page<Zone>, ProviderError> {
        #[derive(Deserialize)]
        struct Count {
            #[serde(rename = "DomainTotal")]
            total: u32,
        }
        #[derive(Deserialize)]
        struct Listing {
            #[serde(rename = "DomainCountInfo")]
            count: Count,
            #[serde(rename = "DomainList")]
            domains: Vec<ListedZone>,
        }
        let body: Listing = decode(payload(response, RequestKind::Read)?, RequestKind::Read)?;
        Ok(Page {
            total: body.count.total,
            entries: body
                .domains
                .into_iter()
                .map(|domain| {
                    if domain.domain_id == 0 {
                        return Err(invalid(RequestKind::Read));
                    }
                    let name = if domain.punycode.is_empty() {
                        &domain.name
                    } else {
                        &domain.punycode
                    };
                    Zone::new(domain.domain_id.to_string(), name)
                })
                .collect::<Result<_, _>>()?,
        })
    }
}

/// A saved zone or record ID, which the operation checked with `valid_*_id` when it
/// started; parsing it again cannot fail, so a failure is a broken invariant.
fn saved_number(id: &str) -> Result<u64, OperationError> {
    number(id).ok_or(OperationError::Invariant(
        "saved DNSPod ID is not a decimal ID",
    ))
}

/// A positive integer in canonical decimal form.
fn number(id: &str) -> Option<u64> {
    id.parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == id)
}

/// `ResourceNotFound.NoDataOfRecord` ("记录列表为空") means the record is gone. API 3.0
/// reports errors in a 200 response; 400 and 404 are accepted because a gateway in front of
/// the API may answer with them, and only the documented code decides.
/// <https://cloud.tencent.com/document/api/1427/56192>
/// <https://cloud.tencent.com/document/api/1427/56191>
fn missing(response: &HttpResponse) -> bool {
    matches!(response.status, 200 | 400 | 404)
        && serde_json::from_slice::<Value>(&response.body).is_ok_and(|body| {
            body["Response"]["Error"]["Code"].as_str() == Some("ResourceNotFound.NoDataOfRecord")
        })
}

fn payload(response: &HttpResponse, kind: RequestKind) -> Result<Value, ProviderError> {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let body = body.get("Response").cloned().unwrap_or(Value::Null);
    if response.status == 200
        && body.get("Error").is_none()
        && body["RequestId"].as_str().is_some_and(|id| !id.is_empty())
    {
        return Ok(body);
    }
    let envelope = serde_json::from_slice::<ErrorEnvelope>(&response.body).ok();
    let details = envelope
        .as_ref()
        .and_then(|envelope| envelope.response.as_ref());
    let error_code = details
        .and_then(|details| details.error.as_ref())
        .and_then(|error| error.code.as_deref());
    let request_id = details
        .and_then(|details| details.request_id.as_deref())
        .and_then(|id| safe_request_id(id, 16));
    Err(api_error(
        response,
        kind,
        ApiErrorDetails {
            classification: classify(error_code),
            // Documented common error codes shorter than the generic 16-byte floor.
            // <https://cloud.tencent.com/document/api/1427/56192>
            provider_code: error_code.and_then(|code| {
                safe_provider_code(
                    code,
                    &[
                        "RequestLimitExceeded",
                        "UnauthorizedOperation",
                        "InternalError",
                        "AuthFailure",
                        "InvalidParameter",
                        "MissingParameter",
                    ],
                )
            }),
            request_id,
        },
    ))
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(rename = "Response")]
    response: Option<ErrorResponse>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ErrorResponse {
    error: Option<ErrorBody>,
    request_id: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(rename = "Code")]
    code: Option<String>,
}

/// Documented error codes that prove the request was refused. Common codes
/// (`AuthFailure.*`, `RequestLimitExceeded.*`) are on the `DNSPod` error-code page, the
/// DNSPod-specific ones in the SDK's error list. `InvalidParameter.RecordExist`,
/// `InvalidParameterValue.RecordExist` and `InvalidParameterValue.TTLTooSmall` appear in
/// neither as of 2026-12-17 and are kept from the original live observations.
/// <https://cloud.tencent.com/document/api/1427/56192>
/// <https://github.com/TencentCloud/tencentcloud-sdk-go/blob/55961e807203dd21d5f76bf6fb88b4404288daff/tencentcloud/dnspod/v20210323/errors.go>
fn classify(code: Option<&str>) -> Option<(ProviderErrorCode, &'static str)> {
    use ProviderErrorCode::{
        AuthenticationFailed, AuthorizationDenied, InvalidRequest, RateLimited, RecordConflict,
        ZoneNotFound,
    };
    let code = code?;
    Some(match code {
        "RequestLimitExceeded"
        | "RequestLimitExceeded.GlobalRegionUinLimitExceeded"
        | "RequestLimitExceeded.IPLimitExceeded"
        | "RequestLimitExceeded.UinLimitExceeded"
        | "RequestLimitExceeded.RequestLimitExceeded" => (RateLimited, "RequestLimitExceeded"),
        "AuthFailure.SignatureFailure"
        | "AuthFailure.SecretIdNotFound"
        | "AuthFailure.SignatureExpire" => (AuthenticationFailed, "AuthFailure"),
        "UnauthorizedOperation" | "AuthFailure.UnauthorizedOperation" => {
            (AuthorizationDenied, "UnauthorizedOperation")
        }
        "ResourceNotFound.NoDataOfDomain" => (ZoneNotFound, "ResourceNotFound.NoDataOfDomain"),
        "InvalidParameter.RecordExist"
        | "InvalidParameterValue.RecordExist"
        | "InvalidParameter.DomainRecordExist" => (RecordConflict, "RecordExist"),
        "InvalidParameter" | "InvalidParameterValue" | "InvalidParameterValue.TTLTooSmall" => {
            (InvalidRequest, "InvalidParameter")
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
