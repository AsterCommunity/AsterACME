pub(in crate::provider) fn publication(id: &aster_acme_dns::PublicationId) -> String {
    format!("asteracme-{id}")
}

pub(in crate::provider) fn is_publication_marker(marker: &str) -> bool {
    let Some(marker) = marker.strip_prefix("asteracme-") else {
        return false;
    };
    marker.parse::<aster_acme_dns::PublicationId>().is_ok()
}

pub(in crate::provider) fn matches_publication(
    marker: &str,
    id: &aster_acme_dns::PublicationId,
) -> bool {
    marker == publication(id)
}
