use anyhow::{Error, Result};
use base64::Engine;
use serde_json::{json, Value};
use std::{
    env,
    io::Write,
    process::{Command, Stdio},
    thread,
};
use url::Url;
use webauthn_authenticator_rs::{softtoken::SoftToken, WebauthnAuthenticator as _};
use webauthn_rs::prelude::{
    COSEAlgorithm, CreationChallengeResponse, Passkey, RequestChallengeResponse,
};

fn run(subcommand: &str, input_file: &[u8]) -> Result<Value, Error> {
    // Allow overriding the webauthn-rp-proxy path so that we can test WASI targets using a
    // host's integration test binary, because WASI doesn't allow spawning processes.
    let program = match env::var("WEBAUTHN_RP_PROXY") {
        Ok(program) => program,
        Err(_) => env!("CARGO_BIN_EXE_webauthn-rp-proxy").to_string(),
    };
    eprintln!("Running webauthn-rp-proxy via: {program:?}");

    let input_file = input_file.to_vec();

    let mut child = Command::new(program)
        .arg("--pretty-print")
        .arg(subcommand)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to start webauthn-rp-proxy");

    let mut stdin = child.stdin.take().expect("should be able to take stdin");
    thread::spawn(move || {
        stdin
            .write_all(&input_file)
            .expect("writing to child process should succeed");
    });

    let output = child
        .wait_with_output()
        .expect("child stdout should be readable");
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn test_register_start() -> Result<(), Error> {
    let input_file = include_bytes!("data/register-start.json");
    let v = run("register-start", input_file)?;

    assert!(v.get("error").is_none());
    assert!(v["client"].is_object());
    assert!(v["client"]["publicKey"].is_object());
    assert!(v["server"].is_object());

    assert!(v["server"]["rs"]["challenge"].is_string());
    Ok(())
}

#[test]
fn test_register_finish() -> Result<(), Error> {
    let input_file = include_bytes!("data/register-finish.json");
    let v = run("register-finish", input_file)?;

    assert!(v.get("client").is_none());
    assert!(v.get("error").is_none());
    assert!(v["server"].is_object());
    assert!(v["server"]["cred"]["cred_id"].is_string());
    Ok(())
}

#[test]
fn test_authenticate_start() -> Result<(), Error> {
    let input_file = include_bytes!("data/authenticate-start.json");
    let v = run("authenticate-start", input_file)?;

    assert!(v.get("error").is_none());
    assert!(v["client"].is_object());
    assert!(v["client"]["publicKey"].is_object());
    assert!(v["server"].is_object());
    assert!(v["server"]["ast"]["credentials"].is_array());
    Ok(())
}

#[test]
fn test_authenticate_finish() -> Result<(), Error> {
    let input_file = include_bytes!("data/authenticate-finish.json");
    let v = run("authenticate-finish", input_file)?;

    assert!(v.get("client").is_none());
    assert!(v.get("error").is_none());
    assert!(v["server"].is_object());
    assert!(v["server"]["cred_id"].is_string());
    Ok(())
}

#[test]
fn test_authenticate_finish_fail() -> Result<(), Error> {
    let input_file = include_bytes!("data/authenticate-finish-fail.json");
    let v = run("authenticate-finish", input_file)?;

    assert_eq!(
        v["error"],
        "missing field `credentials` at line 40 column 5"
    );
    Ok(())
}

/// Test `webauthn-rp-proxy` with `webauthn-authenticator-rs` softtoken.
#[test]
fn test_e2e() -> Result<(), Error> {
    let origin = Url::parse("https://example.com").unwrap();
    let register_start = json!({
        "exclude_credentials": [],
        "rp_id": "example.com",
        "rp_origin": "https://example.com",
        "uuid": "3e3c3857-88af-44ce-94c6-fb5b6f59b6f6",
        "user_name": "name",
        "user_display_name": "Display Name"
    });
    let register_start = run("register-start", &serde_json::to_vec(&register_start)?)?;
    let (mut soft_token, _) = SoftToken::new(true)?;

    let server = register_start.get("server").unwrap();
    let public_key = register_start
        .get("client")
        .unwrap()
        .get("publicKey")
        .unwrap();

    // Send registration challenge to authenticator
    let chal = CreationChallengeResponse {
        public_key: serde_json::from_value(public_key.clone())?,
    };
    let r = serde_json::to_value(soft_token.do_registration(origin.clone(), chal)?)?;

    let register_finish = json!({
        "register_public_key_credential": r,
        "passkey_registration": server.clone(),
        "rp_id": "example.com",
        "rp_origin": "https://example.com"
    });
    let register_finish = run("register-finish", &serde_json::to_vec(&register_finish)?)?;

    let passkey = &register_finish["server"];
    let cred = &passkey["cred"];
    assert_eq!(0, cred["counter"].as_u64().unwrap());
    let parsed_passkey: Passkey = serde_json::from_value(passkey.clone())?;
    assert_eq!(COSEAlgorithm::ES256, *parsed_passkey.cred_algorithm());

    // Authenticate with the credential
    let authenticate_start = json!({
        "passkeys": vec![passkey.clone()],
        "rp_id": "example.com",
        "rp_origin": "https://example.com"
    });
    let authenticate_start = run(
        "authenticate-start",
        &serde_json::to_vec(&authenticate_start)?,
    )?;

    let server = &authenticate_start["server"];
    let public_key = &authenticate_start["client"]["publicKey"];

    // Send authentication challenge to authenticator
    let chal = RequestChallengeResponse {
        public_key: serde_json::from_value(public_key.clone())?,
        mediation: None,
    };
    let r = serde_json::to_value(soft_token.do_authentication(origin.clone(), chal)?)?;

    let authenticate_finish = json!({
        "public_key_credential": r,
        "passkey_authentication": server.clone(),
        "rp_id": "example.com",
        "rp_origin": "https://example.com"
    });
    let authenticate_finish = run(
        "authenticate-finish",
        &serde_json::to_vec(&authenticate_finish)?,
    )?;

    let auth_server = authenticate_finish.get("server").unwrap();
    assert_eq!(
        parsed_passkey.cred_id(),
        &base64::prelude::BASE64_URL_SAFE_NO_PAD
            .decode(auth_server.get("cred_id").unwrap().as_str().unwrap())?
    );
    assert!(auth_server["needs_update"].as_bool().unwrap());
    assert!(auth_server["user_verified"].as_bool().unwrap());
    assert!(!auth_server["backup_state"].as_bool().unwrap());
    assert!(!auth_server["backup_eligible"].as_bool().unwrap());
    assert_eq!(1, auth_server["counter"].as_u64().unwrap());

    Ok(())
}
