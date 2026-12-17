//! Publication markers: a vendor-chosen prefix followed by the publication ID.

/// Prefix used where the vendor's note field has room for it.
#[cfg_attr(
    not(any(
        test,
        feature = "cloudflare",
        feature = "tencent_cloud",
        feature = "huawei_cloud"
    )),
    expect(dead_code, reason = "Alibaba Cloud DNS uses its own shorter prefix")
)]
pub(in crate::provider) const ASTERACME: &str = "asteracme-";

pub(in crate::provider) fn marker(
    prefix: &str,
    publication_id: &aster_acme_dns::PublicationId,
) -> String {
    format!("{prefix}{publication_id}")
}

/// The publication ID carried by `marker`, when it has `prefix` and a valid ID.
pub(in crate::provider) fn marked_id<'a>(prefix: &str, marker: &'a str) -> Option<&'a str> {
    marker
        .strip_prefix(prefix)
        .filter(|id| id.parse::<aster_acme_dns::PublicationId>().is_ok())
}
