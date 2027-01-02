//! `webauthn-rs-core` tests
#[macro_use]
extern crate assert_matches;

use crypto_glue::x509::X509VerificationError;
use std::time::Duration;
use tracing::info;
use url::Url;
use webauthn_authenticator_rs::{
    error::WebauthnCError,
    softtoken::{SoftToken, AAGUID},
    WebauthnAuthenticator as _,
};
use webauthn_rs_core::{
    error::WebauthnError,
    proto::{
        AttestationCaList, AttestationCaListBuilder, AttestationConveyancePreference,
        UserVerificationPolicy,
    },
    WebauthnCore,
};

const AUTHENTICATOR_TIMEOUT: Duration = Duration::from_secs(60);

#[test]
fn uv() {
    let _ = tracing_subscriber::fmt::try_init();
    let origin = Url::parse("https://example.com").unwrap();
    let wan = WebauthnCore::new_unsafe_experts_only(
        "Example RP",
        "example.com",
        vec![origin.clone()],
        AUTHENTICATOR_TIMEOUT,
        None,
        None,
    );

    let (mut wa, _) = SoftToken::new(false).unwrap();

    let unique_id = [67; 16];
    let name = "human";

    let builder = wan
        .new_challenge_register_builder(&unique_id, name, name)
        .unwrap()
        .attestation(AttestationConveyancePreference::Direct)
        .user_verification_policy(UserVerificationPolicy::Required);

    let (mut chal, reg_state) = wan.generate_challenge_register(builder).unwrap();

    // softtoken should refuse to handle it
    assert_matches!(
        wa.do_registration(origin.clone(), chal.clone()),
        Err(WebauthnCError::NotSupported)
    );

    // ... until we turn this into lies
    if let Some(sel) = chal.public_key.authenticator_selection.as_mut() {
        sel.user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;
    }

    let r = wa
        .do_registration(origin.clone(), chal.clone())
        .expect("Failed to register");

    // webauthn-rs should reject us
    assert_matches!(
        wan.register_credential(&r, &reg_state, None),
        Err(WebauthnError::UserNotVerified)
    );

    // More lies
    if let Some(sel) = chal.public_key.authenticator_selection.as_mut() {
        sel.user_verification = UserVerificationPolicy::Preferred;
    }

    let r = wa
        .do_registration(origin.clone(), chal.clone())
        .expect("Failed to register");

    // webauthn-rs should reject us
    assert_matches!(
        wan.register_credential(&r, &reg_state, None),
        Err(WebauthnError::UserNotVerified)
    );

    wa.set_falsify_uv(true);

    let r = wa
        .do_registration(origin.clone(), chal)
        .expect("Failed to register");

    let cred = wan.register_credential(&r, &reg_state, None).unwrap();

    // Credential was enrolled with UV, this should persist
    let creds = vec![cred.clone()];
    let (chal, auth_state) = wan
        .new_challenge_authenticate_builder(creds.clone(), None)
        .and_then(|b| wan.generate_challenge_authenticate(b))
        .unwrap();

    let r = wa
        .do_authentication(origin.clone(), chal)
        .expect("Failed to auth");

    let auth_res = wan
        .authenticate_credential(&r, &auth_state)
        .expect("webauth authentication denied");

    assert!(auth_res.user_verified());
    assert_eq!(auth_res.cred_id(), &cred.cred_id);

    // If we now remove UV, this should fail
    wa.set_falsify_uv(false);

    let (mut chal, auth_state) = wan
        .new_challenge_authenticate_builder(creds.clone(), None)
        .and_then(|b| wan.generate_challenge_authenticate(b))
        .unwrap();

    // We should refuse
    assert_matches!(
        wa.do_authentication(origin.clone(), chal.clone()),
        Err(WebauthnCError::NotSupported)
    );

    // ...until we lie.
    chal.public_key.user_verification = UserVerificationPolicy::Preferred;
    let r = wa
        .do_authentication(origin.clone(), chal.clone())
        .expect("Failed to auth");

    // Then webauthn-rs should reject us
    assert_matches!(
        wan.authenticate_credential(&r, &auth_state),
        Err(WebauthnError::UserNotVerified)
    );

    chal.public_key.user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;
    let r = wa
        .do_authentication(origin.clone(), chal.clone())
        .expect("Failed to auth");
    assert_matches!(
        wan.authenticate_credential(&r, &auth_state),
        Err(WebauthnError::UserNotVerified)
    );
}

#[test]
fn direct_attestation() {
    let _ = tracing_subscriber::fmt::try_init();
    let wan = WebauthnCore::new_unsafe_experts_only(
        "Example RP",
        "example.com",
        vec![url::Url::parse("https://example.com").unwrap()],
        AUTHENTICATOR_TIMEOUT,
        None,
        None,
    );

    let (mut wa, ca_root) = SoftToken::new(true).unwrap();
    let (_, other_ca_root) = SoftToken::new(true).unwrap();

    let unique_id = [
        158, 170, 228, 89, 68, 28, 73, 194, 134, 19, 227, 153, 107, 220, 150, 238,
    ];
    let name = "william";

    let builder = wan
        .new_challenge_register_builder(&unique_id, name, name)
        .unwrap()
        .attestation(AttestationConveyancePreference::Direct)
        .user_verification_policy(UserVerificationPolicy::Preferred);

    let (chal, reg_state) = wan.generate_challenge_register(builder).unwrap();

    info!("🍿 challenge -> {:x?}", chal);

    let r = wa
        .do_registration(Url::parse("https://example.com/auth").unwrap(), chal)
        .expect("Failed to register");

    let mut att_ca_builder = AttestationCaListBuilder::new();
    att_ca_builder
        .insert_device_x509(ca_root, AAGUID, "softtoken".to_string(), Default::default())
        .expect("Failed to build att ca list");
    let att_ca_list: AttestationCaList = att_ca_builder.build();

    let mut att_ca_builder = AttestationCaListBuilder::new();
    att_ca_builder
        .insert_device_x509(
            other_ca_root,
            AAGUID,
            "softtoken".to_string(),
            Default::default(),
        )
        .expect("Failed to build other att ca list");
    let other_att_ca_list: AttestationCaList = att_ca_builder.build();

    let cred = wan
        .register_credential(&r, &reg_state, Some(&att_ca_list))
        .unwrap();

    info!("Credential -> {:?}", cred);

    let (chal, auth_state) = wan
        .new_challenge_authenticate_builder(vec![cred.clone()], None)
        .and_then(|b| wan.generate_challenge_authenticate(b))
        .unwrap();

    let r = wa
        .do_authentication(Url::parse("https://example.com/auth").unwrap(), chal)
        .expect("Failed to auth");

    let auth_res = wan
        .authenticate_credential(&r, &auth_state)
        .expect("webauth authentication denied");

    assert!(auth_res.user_verified());
    assert_eq!(auth_res.cred_id(), &cred.cred_id);
    info!("auth_res -> {:x?}", auth_res);

    // Registration should fail checking against the other CA
    let builder = wan
        .new_challenge_register_builder(&unique_id, name, name)
        .unwrap()
        .attestation(AttestationConveyancePreference::Direct)
        .user_verification_policy(UserVerificationPolicy::Preferred);

    let (chal, reg_state) = wan.generate_challenge_register(builder).unwrap();

    let r = wa
        .do_registration(Url::parse("https://example.com/auth").unwrap(), chal)
        .expect("Failed to register");

    assert_matches!(
        wan.register_credential(&r, &reg_state, Some(&other_att_ca_list)),
        Err(WebauthnError::AttestationChainNotTrusted(
            X509VerificationError::NoMatchingIssuer
        ))
    );
}

#[test]
fn origin() {
    let _ = tracing_subscriber::fmt::try_init();
    let origin = Url::parse("https://example.com").unwrap();
    let other = Url::parse("https://other.example.com").unwrap();
    let wan = WebauthnCore::new_unsafe_experts_only(
        "Example RP",
        "example.com",
        vec![origin.clone(), other.clone()],
        AUTHENTICATOR_TIMEOUT,
        None,
        None,
    );

    let (mut wa, _) = SoftToken::new(false).unwrap();

    let unique_id = [42; 16];
    let name = "human";

    // Create credential normally
    let builder = wan
        .new_challenge_register_builder(&unique_id, name, name)
        .unwrap()
        .attestation(AttestationConveyancePreference::None)
        .user_verification_policy(UserVerificationPolicy::Preferred);
    let (chal, reg_state) = wan.generate_challenge_register(builder).unwrap();
    let r = wa
        .do_registration(origin.clone(), chal)
        .expect("Failed to register");
    let cred = wan.register_credential(&r, &reg_state, None).unwrap();

    // Allowed origins
    for origin in [origin, other] {
        // Authentication with known credential
        let (chal, auth_state) = wan
            .new_challenge_authenticate_builder(vec![cred.clone()], None)
            .and_then(|b| wan.generate_challenge_authenticate(b))
            .unwrap();

        let r = wa
            .do_authentication(origin.clone(), chal)
            .expect("client should accept");

        let r = wan
            .authenticate_credential(&r, &auth_state)
            .expect("server should accept");
        assert!(!r.user_verified());
        assert_eq!(r.cred_id(), &cred.cred_id);

        // Registration
        let builder = wan
            .new_challenge_register_builder(&unique_id, name, name)
            .unwrap()
            .attestation(AttestationConveyancePreference::None)
            .user_verification_policy(UserVerificationPolicy::Preferred);
        let (chal, reg_state) = wan.generate_challenge_register(builder).unwrap();
        let r = wa
            .do_registration(origin.clone(), chal)
            .expect("client should accept");

        let r = wan
            .register_credential(&r, &reg_state, None)
            .expect("server should accept");

        assert_ne!(r.cred_id, cred.cred_id);
    }

    // Rejected origins
    for (origin, allow_client) in [
        ("https://auth.example.com", true),
        ("https://auth.example.net", false),
        ("http://auth.example.com", false),
        ("ftp://example.com", false),
    ] {
        let origin = Url::parse(origin).unwrap();

        // Authentication with known credential
        let (chal, auth_state) = wan
            .new_challenge_authenticate_builder(vec![cred.clone()], None)
            .and_then(|b| wan.generate_challenge_authenticate(b))
            .unwrap();

        let r = wa.do_authentication(origin.clone(), chal);

        if allow_client {
            let r = r.expect(&format!("client should accept: {origin}"));

            // Server side should reject
            assert_matches!(
                wan.authenticate_credential(&r, &auth_state),
                Err(WebauthnError::InvalidRPOrigin)
            );
        } else {
            assert_matches!(r, Err(WebauthnCError::Security), "client should reject");
        }

        // Registration
        let builder = wan
            .new_challenge_register_builder(&unique_id, name, name)
            .unwrap()
            .attestation(AttestationConveyancePreference::None)
            .user_verification_policy(UserVerificationPolicy::Preferred);
        let (chal, reg_state) = wan.generate_challenge_register(builder).unwrap();
        let r = wa.do_registration(origin.clone(), chal);

        if allow_client {
            let r = r.expect(&format!("client should accept: {origin}"));

            // Server side should reject
            assert_matches!(
                wan.register_credential(&r, &reg_state, None),
                Err(WebauthnError::InvalidRPOrigin)
            );
        } else {
            assert_matches!(r, Err(WebauthnCError::Security), "client should reject");
        }
    }
}
