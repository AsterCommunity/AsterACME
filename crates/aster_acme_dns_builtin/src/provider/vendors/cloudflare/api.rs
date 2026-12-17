//! Cloudflare API v4 requests and responses for the individual-record lifecycle.
use crate::provider::common::{
    individual::api::{
        BeforeCreate, IndividualApi, Marking, Page, Record, Zone, ZoneLookup, ZoneSource,
    },
    marker::ASTERACME,
    native::{
        ApiErrorDetails, api_error, decode, invalid, safe_provider_code, safe_request_id,
        status_code,
    },
};
use aster_acme_dns::{
    CleanupStatus, DnsRecord, ProviderError, RequestedTtl,
    operation::{HttpMethod, HttpRequest, HttpResponse, OperationError, RequestKind},
    routing::absolute_name,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use zeroize::Zeroizing;

const API: &str = "https://api.cloudflare.com/client/v4";
// `ttl` 1 means "automatic", which is 300 seconds for DNS-only records.
// <https://developers.cloudflare.com/dns/manage-dns-records/reference/ttl/>
const AUTOMATIC_TTL: u32 = 300;

/// Cloudflare's TTL rule, and the only place it lives. `ttl` is optional on create and
/// defaults to 1 ("automatic"), so the DNS service's default omits it; requested values
/// are clamped to the accepted 60..=86400, and this backend never sends 1 itself.
/// <https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/>
/// <https://developers.cloudflare.com/dns/manage-dns-records/reference/ttl/>
pub(super) fn request_ttl(ttl: RequestedTtl) -> Option<u32> {
    ttl.seconds().map(|ttl| ttl.clamp(60, 86400))
}

pub(super) struct Cloudflare {
    pub(super) token: Zeroizing<String>,
    /// Configured zone ID; discovery runs when absent.
    pub(super) zone: Option<String>,
}

/// Cloudflare zone and record IDs are 32 hexadecimal characters.
pub(super) fn valid_hex_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Deserialize)]
struct Envelope<T> {
    result: Option<T>,
    result_info: Option<PageInfo>,
}

#[derive(Deserialize)]
struct PageInfo {
    page: u32,
    total_count: u32,
}

#[derive(Deserialize)]
struct ListedZone {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct CfRecord {
    id: String,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    content: String,
    ttl: u32,
    comment: Option<String>,
}

#[derive(Serialize)]
struct CreateTxtBody<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    name: &'a str,
    content: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<u32>,
    comment: &'a str,
}

impl Cloudflare {
    fn request(
        &self,
        method: HttpMethod,
        path: &str,
        body: Vec<u8>,
        kind: RequestKind,
    ) -> HttpRequest {
        HttpRequest {
            operation: None,
            method,
            url: format!("{API}{path}"),
            headers: vec![
                (
                    "Authorization".into(),
                    format!("Bearer {}", self.token.as_str()),
                ),
                ("Content-Type".into(), "application/json".into()),
            ],
            body,
            kind,
        }
    }

    fn record(record: CfRecord, zone: &Zone) -> Result<Record, ProviderError> {
        let owner = absolute_name(&record.name).map_err(|_| invalid(RequestKind::Read))?;
        let relative = zone
            .relative(&owner)
            .ok_or_else(|| invalid(RequestKind::Read))?;
        Ok(Record {
            relative_name: relative.to_owned(),
            id: record.id,
            kind: record.kind,
            value: record.content,
            marker: record.comment,
            ttl: if record.ttl == 1 {
                AUTOMATIC_TTL
            } else {
                record.ttl
            },
            // Cloudflare records have no disabled state and no resolution lines.
            enabled: true,
            default_line: true,
        })
    }
}

impl IndividualApi for Cloudflare {
    const MARKER_PREFIX: &'static str = ASTERACME;
    // Record comments hold 100 characters on the Free plan, 500 on paid plans.
    // <https://developers.cloudflare.com/dns/manage-dns-records/reference/record-attributes/>
    const MARKER_MAX: usize = 100;
    // List zones accepts at most 50 per page.
    // <https://developers.cloudflare.com/api/resources/zones/methods/list/>
    const PAGE_SIZE: u32 = 50;

    fn valid_record_id(id: &str) -> bool {
        valid_hex_id(id)
    }

    fn valid_zone_id(id: &str) -> bool {
        valid_hex_id(id)
    }

    type ZoneFacts = ();

    fn marking(&self) -> Marking<Self> {
        Marking::Inline
    }

    fn zone_source(&self) -> Result<ZoneSource<Self>, OperationError> {
        Ok(match &self.zone {
            Some(id) => ZoneSource::Pinned {
                request: self.request(
                    HttpMethod::Get,
                    &format!("/zones/{id}"),
                    Vec::new(),
                    RequestKind::Read,
                ),
                parse: |api, response| api.pinned_zone(&response),
            },
            // Exact lookups ask for at most one name per owner label, never the whole
            // account; `name` matches the zone's domain name exactly.
            // <https://developers.cloudflare.com/api/resources/zones/methods/list/>
            None => ZoneSource::ByName(ZoneLookup {
                request: |api, candidate| Ok(api.zone_by_name(candidate)),
                parse: |_, response| Self::zones_named(&response),
            }),
        })
    }

    fn before_create(&self, _: &Zone) -> Result<BeforeCreate<Self>, OperationError> {
        Ok(BeforeCreate::Ready(()))
    }

    fn list(&self, zone: &Zone, relative: &str, page: u32) -> Result<HttpRequest, OperationError> {
        // Owners are validated DNS names, so they carry no query delimiters.
        let zone_name = zone.name.trim_end_matches('.');
        let owner = if relative == "@" {
            zone_name.to_owned()
        } else {
            format!("{relative}.{zone_name}")
        };
        Ok(self.request(
            HttpMethod::Get,
            &format!(
                "/zones/{}/dns_records?type=TXT&name={owner}&per_page={}&page={page}",
                zone.id,
                Self::PAGE_SIZE
            ),
            Vec::new(),
            RequestKind::Read,
        ))
    }

    fn records(
        &self,
        response: HttpResponse,
        zone: &Zone,
        page: u32,
    ) -> Result<Page<Record>, ProviderError> {
        let envelope: Envelope<Vec<CfRecord>> = payload(&response, RequestKind::Read)?;
        let total = page_total(envelope.result_info, page)?;
        Ok(Page {
            total,
            entries: envelope
                .result
                .ok_or_else(|| invalid(RequestKind::Read))?
                .into_iter()
                .map(|record| Self::record(record, zone))
                .collect::<Result<_, _>>()?,
        })
    }

    fn inspect(&self, zone: &Zone, id: &str) -> Result<HttpRequest, OperationError> {
        Ok(self.request(
            HttpMethod::Get,
            &format!("/zones/{}/dns_records/{id}", zone.id),
            Vec::new(),
            RequestKind::Read,
        ))
    }

    fn inspected(
        &self,
        response: HttpResponse,
        zone: &Zone,
    ) -> Result<Option<Record>, ProviderError> {
        if missing(&response) {
            return Ok(None);
        }
        let envelope: Envelope<CfRecord> = payload(&response, RequestKind::Read)?;
        let record = envelope.result.ok_or_else(|| invalid(RequestKind::Read))?;
        Self::record(record, zone).map(Some)
    }

    fn create(
        &self,
        zone: &Zone,
        _: &str,
        record: &DnsRecord,
        marker: &str,
        (): &(),
    ) -> Result<HttpRequest, OperationError> {
        let owner = absolute_name(&record.name)
            .map_err(|_| OperationError::Invariant("invalid Cloudflare DNS name"))?;
        let body = serde_json::to_vec(&CreateTxtBody {
            kind: "TXT",
            name: owner.trim_end_matches('.'),
            content: &record.value,
            ttl: request_ttl(record.ttl_seconds),
            comment: marker,
        })
        .map_err(|_| OperationError::Invariant("cannot encode Cloudflare request"))?;
        Ok(self.request(
            HttpMethod::Post,
            &format!("/zones/{}/dns_records", zone.id),
            body,
            RequestKind::Mutation,
        ))
    }

    fn created(&self, response: HttpResponse) -> Result<String, ProviderError> {
        let envelope: Envelope<Value> = payload(&response, RequestKind::Mutation)?;
        envelope
            .result
            .as_ref()
            .and_then(|result| result.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| invalid(RequestKind::Mutation))
    }

    fn delete(&self, zone: &Zone, id: &str) -> Result<HttpRequest, OperationError> {
        Ok(self.request(
            HttpMethod::Delete,
            &format!("/zones/{}/dns_records/{id}", zone.id),
            Vec::new(),
            RequestKind::Mutation,
        ))
    }

    fn deleted(&self, response: HttpResponse, id: &str) -> Result<CleanupStatus, ProviderError> {
        if missing(&response) {
            return Ok(CleanupStatus::AlreadyAbsent);
        }
        let envelope: Envelope<Value> = payload(&response, RequestKind::Mutation)?;
        if envelope
            .result
            .as_ref()
            .and_then(|result| result.get("id"))
            .and_then(Value::as_str)
            != Some(id)
        {
            return Err(invalid(RequestKind::Mutation));
        }
        Ok(CleanupStatus::Removed)
    }
}

impl Cloudflare {
    fn zone_by_name(&self, candidate: &str) -> HttpRequest {
        // Candidates are validated absolute DNS names, so they carry no query delimiters.
        self.request(
            HttpMethod::Get,
            &format!(
                "/zones?name={}&status=active&per_page={}&page=1",
                candidate.trim_end_matches('.'),
                Self::PAGE_SIZE
            ),
            Vec::new(),
            RequestKind::Read,
        )
    }

    fn zones_named(response: &HttpResponse) -> Result<Vec<Zone>, ProviderError> {
        let envelope: Envelope<Vec<ListedZone>> = payload(response, RequestKind::Read)?;
        let total = page_total(envelope.result_info, 1)?;
        let zones = envelope.result.ok_or_else(|| invalid(RequestKind::Read))?;
        if usize::try_from(total).ok() != Some(zones.len()) {
            return Err(invalid(RequestKind::Read));
        }
        zones
            .into_iter()
            .map(|zone| {
                if !valid_hex_id(&zone.id) {
                    return Err(invalid(RequestKind::Read));
                }
                Zone::new(zone.id.to_ascii_lowercase(), &zone.name)
            })
            .collect()
    }

    fn pinned_zone(&self, response: &HttpResponse) -> Result<Zone, ProviderError> {
        let envelope: Envelope<ListedZone> = payload(response, RequestKind::Read)?;
        let zone = envelope.result.ok_or_else(|| invalid(RequestKind::Read))?;
        if self.zone.as_deref() != Some(zone.id.to_ascii_lowercase().as_str()) {
            return Err(invalid(RequestKind::Read));
        }
        Zone::new(zone.id.to_ascii_lowercase(), &zone.name)
    }
}

fn page_total(info: Option<PageInfo>, page: u32) -> Result<u32, ProviderError> {
    let info = info.ok_or_else(|| invalid(RequestKind::Read))?;
    if info.page != page {
        return Err(invalid(RequestKind::Read));
    }
    Ok(info.total_count)
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    success: bool,
    #[serde(default)]
    errors: Vec<ErrorEntry>,
}

#[derive(Deserialize)]
struct ErrorEntry {
    code: Value,
}

impl ErrorEnvelope {
    fn first_code(&self) -> Option<String> {
        let code = &self.errors.first()?.code;
        code.as_u64()
            .map(|code| code.to_string())
            .or_else(|| code.as_str().map(str::to_owned))
    }
}

/// The record does not exist: 404 with Cloudflare error 81044 ("Record does not exist."),
/// as exercised by Cloudflare's own Terraform provider against the live API.
/// <https://github.com/cloudflare/terraform-provider-cloudflare/blob/0e040ec1e5f26a6b56da37802cb05bc3457ec65b/internal/services/dns_record/deleted_zone_test.go#L39>
fn missing(response: &HttpResponse) -> bool {
    response.status == 404
        && serde_json::from_slice::<ErrorEnvelope>(&response.body).is_ok_and(|envelope| {
            !envelope.success
                && envelope
                    .errors
                    .iter()
                    .any(|error| error.code.as_u64() == Some(81044))
        })
}

/// Decode a successful envelope or classify the failure.
///
/// Every v4 response is an envelope with `success`, `errors` and `result`; a refusal answers
/// `success: false` with coded `errors`, as in Cloudflare's own Terraform provider fixtures
/// for 400, 403 and 404. Only such a body proves the request was refused; the status then
/// picks the stable code through the shared table.
/// <https://developers.cloudflare.com/fundamentals/api/how-to/make-api-calls/>
/// <https://github.com/cloudflare/terraform-provider-cloudflare/blob/0e040ec1e5f26a6b56da37802cb05bc3457ec65b/internal/services/dns_record/deleted_zone_test.go#L28-L40>
fn payload<T: DeserializeOwned>(
    response: &HttpResponse,
    kind: RequestKind,
) -> Result<Envelope<T>, ProviderError> {
    let envelope = serde_json::from_slice::<ErrorEnvelope>(&response.body).ok();
    if (200..300).contains(&response.status) && envelope.as_ref().is_some_and(|e| e.success) {
        let body = serde_json::from_slice::<Value>(&response.body).map_err(|_| invalid(kind))?;
        return decode(body, kind);
    }
    let rejected = envelope.as_ref().filter(|envelope| !envelope.success);
    Err(api_error(
        response,
        kind,
        ApiErrorDetails {
            classification: rejected.map(|_| (status_code(response.status), "CloudflareRejected")),
            provider_code: rejected
                .and_then(ErrorEnvelope::first_code)
                .and_then(|code| safe_provider_code(&code, &[]).or_else(|| numeric(&code))),
            // `cf-ray` identifies the request in Cloudflare support cases.
            // <https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-ray>
            request_id: response
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("cf-ray"))
                .and_then(|(_, value)| std::str::from_utf8(value).ok())
                .and_then(|value| safe_request_id(value, 1)),
        },
    ))
}

/// Cloudflare error codes are short integers, which are safe to display.
fn numeric(code: &str) -> Option<String> {
    ((1..=10).contains(&code.len()) && code.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| code.to_owned())
}
