//! `webauthn-rs` passkey tests
#[macro_use]
extern crate assert_matches;

use std::time::Duration;
use url::Url;
use uuid::Uuid;
use webauthn_authenticator_rs::{
    error::WebauthnCError, softtoken::SoftToken, WebauthnAuthenticator as _,
};
use webauthn_rs::{prelude::WebauthnError, WebauthnBuilder};
use webauthn_rs_core::proto::UserVerificationPolicy;

const AUTHENTICATOR_TIMEOUT: Duration = Duration::from_secs(60);

#[test]
fn uv() {
    let _ = tracing_subscriber::fmt::try_init();
    let origin = Url::parse("https://example.com").unwrap();
    let (mut wa, _) = SoftToken::new(false).unwrap();

    let builder = WebauthnBuilder::new("example.com", &origin).unwrap();
    let wan = builder
        .rp_name("Example RP")
        .timeout(AUTHENTICATOR_TIMEOUT)
        .build()
        .unwrap();

    let user_unique_id = Uuid::new_v4();
    let name = "human";
    let (mut chal, reg_state) = wan
        .start_passkey_registration(user_unique_id, name, name, None)
        .unwrap();

    // softtoken should refuse to handle it
    assert_matches!(
        wa.do_registration(origin.clone(), chal.clone()),
        Err(WebauthnCError::NotSupported)
    );

    // ... until we turn this into lies
    chal.public_key
        .authenticator_selection
        .as_mut()
        .unwrap()
        .user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;

    // CredProtect should block this
    assert_matches!(
        wa.do_registration(origin.clone(), chal.clone()),
        Err(WebauthnCError::NotSupported)
    );

    let cred_protect = chal
        .public_key
        .extensions
        .as_mut()
        .unwrap()
        .cred_protect
        .take();

    let r = wa
        .do_registration(origin.clone(), chal.clone())
        .expect("Failed to register");

    // webauthn-rs should reject us
    assert_matches!(
        wan.finish_passkey_registration(&r, &reg_state),
        Err(WebauthnError::UserNotVerified)
    );

    // More lies
    chal.public_key
        .authenticator_selection
        .as_mut()
        .unwrap()
        .user_verification = UserVerificationPolicy::Preferred;

    let r = wa
        .do_registration(origin.clone(), chal.clone())
        .expect("Failed to register");

    // webauthn-rs should reject us
    assert_matches!(
        wan.finish_passkey_registration(&r, &reg_state),
        Err(WebauthnError::UserNotVerified)
    );

    wa.set_falsify_uv(true);
    chal.public_key
        .authenticator_selection
        .as_mut()
        .unwrap()
        .user_verification = UserVerificationPolicy::Required;
    chal.public_key.extensions.as_mut().unwrap().cred_protect = cred_protect;

    let r = wa
        .do_registration(origin.clone(), chal)
        .expect("Failed to register");

    let cred = wan.finish_passkey_registration(&r, &reg_state).unwrap();

    // Credential was enrolled with UV, this should persist
    let creds = vec![cred.clone()];
    let (chal, auth_state) = wan.start_passkey_authentication(&creds).unwrap();

    let r = wa
        .do_authentication(origin.clone(), chal)
        .expect("Failed to auth");

    let auth_res = wan
        .finish_passkey_authentication(&r, &auth_state)
        .expect("webauth authentication denied");

    assert!(auth_res.user_verified());
    assert_eq!(auth_res.cred_id(), cred.cred_id());

    // If we now remove UV, this should fail
    wa.set_falsify_uv(false);

    let (mut chal, auth_state) = wan.start_passkey_authentication(&creds).unwrap();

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
        wan.finish_passkey_authentication(&r, &auth_state),
        Err(WebauthnError::UserNotVerified)
    );

    chal.public_key.user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;
    let r = wa
        .do_authentication(origin.clone(), chal.clone())
        .expect("Failed to auth");
    assert_matches!(
        wan.finish_passkey_authentication(&r, &auth_state),
        Err(WebauthnError::UserNotVerified)
    );
}
