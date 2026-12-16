//! Generate every advertised key and verify the actual CSR signature and PEM artifacts.
use crate::crypto::key_algorithm::*;
use crate::{
    identifier::{DnsIdentifier, Identifier},
    issuance::certificate,
};
use aws_lc_rs::signature;
use rcgen::{CertificateParams, Issuer};

#[test]
fn every_supported_algorithm_generates_valid_csr_and_matching_certificate_artifacts() {
    let identifiers = [
        Identifier::Dns(DnsIdentifier::new("example.com").unwrap()),
        Identifier::Dns(DnsIdentifier::new("*.example.com").unwrap()),
    ];
    let ca = Issuer::new(
        CertificateParams::new(Vec::<String>::new()).unwrap(),
        KeyPair::generate().unwrap(),
    );
    for algorithm in KeyAlgorithm::ALL.iter().copied() {
        let material = certificate::generate(&identifiers, algorithm).unwrap();
        algorithm.validate_key(&material.key).unwrap();
        assert_eq!(serde_json::to_value(algorithm).unwrap(), algorithm.as_str());
        assert_eq!(
            serde_json::from_str::<KeyAlgorithm>(&serde_json::to_string(&algorithm).unwrap())
                .unwrap(),
            algorithm
        );
        assert_eq!(
            algorithm.as_str().parse::<KeyAlgorithm>().ok(),
            Some(algorithm)
        );
        let (rest, csr) =
            x509_parser::certification_request::X509CertificationRequest::from_der(&material.csr)
                .unwrap();
        assert_eq!(rest, &[] as &[u8]);
        // Select an independent verifier explicitly, including P-521 SHA-512 which
        // x509-parser's convenience verifier does not currently dispatch.
        let verifier: &dyn signature::VerificationAlgorithm = match algorithm {
            KeyAlgorithm::EcdsaP256 => &signature::ECDSA_P256_SHA256_ASN1,
            KeyAlgorithm::EcdsaP384 => &signature::ECDSA_P384_SHA384_ASN1,
            KeyAlgorithm::EcdsaP521 => &signature::ECDSA_P521_SHA512_ASN1,
            KeyAlgorithm::Ed25519 => &signature::ED25519,
            KeyAlgorithm::Rsa2048
            | KeyAlgorithm::Rsa3072
            | KeyAlgorithm::Rsa4096
            | KeyAlgorithm::Rsa8192 => &signature::RSA_PKCS1_2048_8192_SHA256,
        };
        let public = &csr.certification_request_info.subject_pki;
        signature::UnparsedPublicKey::new(verifier, &public.subject_public_key.data)
            .verify(
                csr.certification_request_info.raw,
                &csr.signature_value.data,
            )
            .unwrap();
        let names = csr
            .requested_extensions()
            .unwrap()
            .find_map(|ext| match ext {
                x509_parser::extensions::ParsedExtension::SubjectAlternativeName(names) => {
                    Some(names.general_names.clone())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(names.len(), 2);
        let key = KeyPair::try_from(material.key.as_slice()).unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.subject_alt_names = identifiers
            .iter()
            .filter_map(|identifier| identifier.as_dns())
            .map(|dns| rcgen::SanType::DnsName(dns.value().as_str().try_into().unwrap()))
            .collect();
        let leaf = params.signed_by(&key, &ca).unwrap();
        let pem = leaf.pem();
        certificate::validate(pem.as_bytes(), &material.key, &identifiers).unwrap();
        let artifacts = certificate::artifacts(pem.as_bytes(), &material.key).unwrap();
        let restored = KeyPair::from_pem(&artifacts.private_key).unwrap();
        assert_eq!(restored.der_bytes(), key.der_bytes());
        let wrong = KeyPair::generate().unwrap();
        assert!(
            certificate::validate(pem.as_bytes(), &wrong.serialize_der(), &identifiers).is_err()
        );
        if algorithm != KeyAlgorithm::EcdsaP256 {
            assert!(KeyAlgorithm::EcdsaP256.validate_key(&material.key).is_err());
        }
    }
}

#[test]
fn invalid_choice_and_key_data_fail_without_fallback() {
    assert_eq!(KeyAlgorithm::default(), KeyAlgorithm::EcdsaP256);
    for value in ["rsa-1024", "rsa-16384", "ec-257", "", "ECDSA-P256"] {
        assert!(value.parse::<KeyAlgorithm>().is_err());
        assert!(serde_json::from_str::<KeyAlgorithm>(&format!("\"{value}\"")).is_err());
    }
    for algorithm in KeyAlgorithm::ALL.iter().copied() {
        assert!(algorithm.validate_key(b"invalid pkcs8").is_err());
    }
}

#[test]
fn pkcs1_and_sec1_inner_keys_are_not_accepted_as_pkcs8() {
    for algorithm in [KeyAlgorithm::Rsa2048, KeyAlgorithm::EcdsaP256] {
        let key = algorithm.generate().unwrap();
        let der = key.serialize_der();
        let (_, object) = x509_parser::der_parser::der::parse_der_sequence(&der).unwrap();
        let fields = object.as_sequence().unwrap();
        let inner = fields[2].as_slice().unwrap();
        assert!(x509_parser::der_parser::der::parse_der_sequence(inner).is_ok());
        assert!(KeyAlgorithm::from_pkcs8(inner).is_err());
        assert!(algorithm.validate_key(inner).is_err());
        assert!(KeyAlgorithm::from_pkcs8(&der).is_ok());
    }
}
