use crate::provider::common::rpc::{key_field, validate_keys};

#[test]
fn key_boundaries_fail_closed() {
    assert!(validate_keys("", "secret").is_err());
    assert!(validate_keys(&"a".repeat(129), "secret").is_err());
    assert!(validate_keys("bad key", "secret").is_err());
    assert!(validate_keys("valid", "").is_err());
    assert!(validate_keys("valid", "bad\nsecret").is_err());
    assert!(validate_keys("valid", "secret").is_ok());
    assert!(key_field("id", "label").sensitive);
}

#[cfg(any(feature = "aliyun", feature = "huawei_cloud"))]
#[test]
fn canonical_query_encodes_outside_unreserved_and_sorts_encoded_pairs() {
    use crate::provider::common::rpc::{canonical_query, percent};
    assert_eq!(percent("a-_.~ /=中"), "a-_.~%20%2F%3D%E4%B8%AD");
    assert_eq!(
        canonical_query(&[("b", "2 3"), ("a", "z"), ("a", "y")]),
        "a=y&a=z&b=2%203"
    );
}
