//! `webauthn-rs` security key tests
#[macro_use]
extern crate assert_matches;

use std::time::Duration;
use url::Url;
use uuid::Uuid;
use webauthn_authenticator_rs::{softtoken::SoftToken, WebauthnAuthenticator as _};
use webauthn_rs::WebauthnBuilder;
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
    let (chal, reg_state) = wan
        .start_securitykey_registration(user_unique_id, name, name, None, None, None)
        .unwrap();

    let asc = chal.public_key.authenticator_selection.as_ref().unwrap();
    assert_matches!(asc.user_verification, UserVerificationPolicy::Preferred);

    // softtoken should allow it
    let r = wa
        .do_registration(origin.clone(), chal.clone())
        .expect("Failed to register");

    let cred = wan.finish_securitykey_registration(&r, &reg_state).unwrap();

    // Credential was enrolled without UV, this should persist
    let creds = vec![cred.clone()];
    let (chal, auth_state) = wan.start_securitykey_authentication(&creds).unwrap();
    assert_matches!(
        chal.public_key.user_verification,
        UserVerificationPolicy::Preferred
    );

    let r = wa
        .do_authentication(origin.clone(), chal)
        .expect("Failed to auth");

    let auth_res = wan
        .finish_securitykey_authentication(&r, &auth_state)
        .expect("webauth authentication denied");

    assert!(!auth_res.user_verified());
    assert_eq!(auth_res.cred_id(), cred.cred_id());
}

#[test]
fn uv_user_presence_only() {
    let _ = tracing_subscriber::fmt::try_init();
    let origin = Url::parse("https://example.com").unwrap();
    let (soft_token, _) = SoftToken::new(false).unwrap();
    let mut wa = soft_token;

    // now with a more complete
    let builder = WebauthnBuilder::new("example.com", &origin).unwrap();
    let wan = builder
        .rp_name("Example RP")
        .timeout(AUTHENTICATOR_TIMEOUT)
        .danger_set_user_presence_only_security_keys(true)
        .build()
        .unwrap();

    let user_unique_id = Uuid::new_v4();
    let name = "human";
    let (chal, reg_state) = wan
        .start_securitykey_registration(user_unique_id, name, name, None, None, None)
        .unwrap();

    let r = wa
        .do_registration(origin.clone(), chal)
        .expect("Failed to register");

    let cred = wan.finish_securitykey_registration(&r, &reg_state).unwrap();

    // Credential was enrolled without UV, this should persist
    let creds = vec![cred.clone()];
    let (chal, auth_state) = wan.start_securitykey_authentication(&creds).unwrap();

    let r = wa
        .do_authentication(origin.clone(), chal)
        .expect("Failed to auth");

    let auth_res = wan
        .finish_securitykey_authentication(&r, &auth_state)
        .expect("webauth authentication denied");

    assert!(!auth_res.user_verified());
    assert_eq!(auth_res.cred_id(), cred.cred_id());
}
