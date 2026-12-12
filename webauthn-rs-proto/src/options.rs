//! Types that define options as to how an authenticator may interact with
//! with the server.

use crate::COSEAlgorithm;
use serde::{Deserialize, Serialize};
use serde_with::{
    base64::{Base64, UrlSafe},
    formats::Unpadded,
    serde_as, IfIsHumanReadable,
};
use std::fmt::Display;
use std::{collections::BTreeMap, str::FromStr};

/// Defines the User Authenticator Verification policy. This is documented
/// <https://w3c.github.io/webauthn/#enumdef-userverificationrequirement>, and each
/// variant lists it's effects.
///
/// To be clear, Verification means that the Authenticator perform extra or supplementary
/// interaction with the user to verify who they are. An example of this is Apple Touch Id
/// required a fingerprint to be verified, or a yubico device requiring a pin in addition to
/// a touch event.
///
/// An example of a non-verified interaction is a yubico device with no pin where touch is
/// the only interaction - we only verify a user is present, but we don't have extra details
/// to the legitimacy of that user.
///
/// As UserVerificationPolicy is *only* used in credential registration, this stores the
/// verification state of the credential in the persisted credential. These persisted
/// credentials define which UserVerificationPolicy is issued during authentications.
///
/// **IMPORTANT** - Due to limitations of the webauthn specification, CTAP devices, and browser
/// implementations, the only secure choice as an RP is *required*.
///
/// > ⚠️  **WARNING** - discouraged is marked with a warning, as some authenticators
/// > will FORCE verification during registration but NOT during authentication.
/// > This makes it impossible for a relying party to *consistently* enforce user verification,
/// > which can confuse users and lead them to distrust user verification is being enforced.
///
/// > ⚠️  **WARNING** - preferred can lead to authentication errors in some cases due to browser
/// > peripheral exchange allowing authentication verification bypass. Webauthn RS is not vulnerable
/// > to these bypasses due to our
/// > tracking of UV during registration through authentication, however preferred can cause
/// > legitimate credentials to not prompt for UV correctly due to browser perhipheral exchange
/// > leading Webauthn RS to deny them in what should otherwise be legitimate operations.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[allow(non_camel_case_types)]
#[serde(rename_all = "lowercase")]
pub enum UserVerificationPolicy {
    /// Require user verification bit to be set, and fail the registration or authentication
    /// if false. If the authenticator is not able to perform verification, it will not be
    /// usable with this policy.
    ///
    /// This policy is the default as it is the only secure and consistent user verification option.
    #[serde(rename = "required")]
    #[default]
    Required,
    /// Prefer UV if possible, but ignore if not present. In other webauthn deployments this is bypassable
    /// as it implies the library will not check UV is set correctly for this credential. Webauthn-RS
    /// is *not* vulnerable to this as we check the UV state always based on it's presence at registration.
    ///
    /// However, in some cases use of this policy can lead to some credentials failing to verify
    /// correctly due to browser peripheral exchange bypasses.
    #[serde(rename = "preferred")]
    Preferred,
    /// Discourage - but do not prevent - user verification from being supplied. Many CTAP devices
    /// will attempt UV during registration but not authentication leading to user confusion.
    #[serde(rename = "discouraged")]
    Discouraged_DO_NOT_USE,
}

/// Relying Party Entity
#[derive(Debug, Serialize, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RelyingParty {
    /// The name of the relying party.
    ///
    /// This field is *REQUIRED* for WebAuthn, but is *OPTIONAL* in CTAP2.
    #[serde(default)]
    pub name: String,
    /// The id of the relying party.
    pub id: String,
    // Note: "icon" is deprecated: https://github.com/w3c/webauthn/pull/1337
}

/// User Entity
#[serde_as]
#[derive(Debug, Serialize, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct User {
    /// The user's id in base64 form. This MUST be a unique id, and
    /// must NOT contain personally identifying information, as this value can NEVER
    /// be changed. If in doubt, use a UUID.
    #[serde_as(as = "IfIsHumanReadable<Base64<UrlSafe, Unpadded>>")]
    pub id: Vec<u8>,
    /// A detailed name for the account, such as an email address. This value
    /// **can** change, so **must not** be used as a primary key.
    ///
    /// This field is *OPTIONAL* in CTAP2.
    #[serde(default)]
    pub name: String,
    /// The user's preferred name for display. This value **can** change, so
    /// **must not** be used as a primary key.
    ///
    /// This field *SHOULD* be set to an empty string by the relying party in WebAuthn when there
    /// is "no suitable or human-palatable name is available".
    ///
    /// This field is *OPTIONAL* in CTAP2.
    #[serde(default)]
    pub display_name: String,
    // Note: "icon" is deprecated: https://github.com/w3c/webauthn/pull/1337
}

/// Public key cryptographic parameters
#[derive(Debug, Serialize, Clone, Deserialize, PartialEq, Eq)]
pub struct PubKeyCredParams {
    /// The algorithm in use defined by COSE.
    pub alg: i64,
    /// The type of public-key credential.
    #[serde(rename = "type")]
    pub type_: String,
}

impl PubKeyCredParams {
    /// Get the [`COSEAlgorithm`] identifier for this algorithm.
    pub fn cose_alg(&self) -> Option<COSEAlgorithm> {
        COSEAlgorithm::try_from(self.alg).ok()
    }
}

/// <https://www.w3.org/TR/webauthn/#enumdef-attestationconveyancepreference>
#[derive(Debug, Serialize, Clone, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AttestationConveyancePreference {
    /// Do not request attestation.
    /// <https://www.w3.org/TR/webauthn/#dom-attestationconveyancepreference-none>
    #[default]
    None,

    /// Request attestation in a semi-anonymized form.
    /// <https://www.w3.org/TR/webauthn/#dom-attestationconveyancepreference-indirect>
    Indirect,

    /// Request attestation in a direct form.
    /// <https://www.w3.org/TR/webauthn/#dom-attestationconveyancepreference-direct>
    Direct,
}

/// <https://www.w3.org/TR/webauthn/#enumdef-authenticatortransport>
#[derive(Debug, Serialize, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[allow(unused)]
pub enum AuthenticatorTransport {
    /// <https://www.w3.org/TR/webauthn/#dom-authenticatortransport-usb>
    Usb,
    /// <https://www.w3.org/TR/webauthn/#dom-authenticatortransport-nfc>
    Nfc,
    /// <https://www.w3.org/TR/webauthn/#dom-authenticatortransport-ble>
    Ble,
    /// <https://www.w3.org/TR/webauthn/#dom-authenticatortransport-internal>
    Internal,
    /// Hybrid transport, formerly caBLE. Part of the level 3 draft specification.
    /// <https://w3c.github.io/webauthn/#dom-authenticatortransport-hybrid>
    Hybrid,
    /// Test transport; used for Windows 10.
    Test,
    /// An unknown transport was provided - it will be ignored.
    #[serde(other)]
    Unknown,
}

impl FromStr for AuthenticatorTransport {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use AuthenticatorTransport::*;

        // "internal" is longest (8 chars)
        if s.len() > 8 {
            return Err(());
        }

        Ok(match s.to_ascii_lowercase().as_str() {
            "usb" => Usb,
            "nfc" => Nfc,
            "ble" => Ble,
            "internal" => Internal,
            "test" => Test,
            "hybrid" => Hybrid,
            &_ => return Err(()),
        })
    }
}

impl Display for AuthenticatorTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_ref())
    }
}

impl AsRef<str> for AuthenticatorTransport {
    fn as_ref(&self) -> &'static str {
        use AuthenticatorTransport::*;
        match self {
            Usb => "usb",
            Nfc => "nfc",
            Ble => "ble",
            Internal => "internal",
            Test => "test",
            Hybrid => "hybrid",
            Unknown => "unknown",
        }
    }
}

/// The type of attestation on the credential
///
/// <https://www.iana.org/assignments/webauthn/webauthn.xhtml>
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub enum AttestationFormat {
    /// Packed attestation
    #[serde(rename = "packed", alias = "Packed")]
    Packed,
    /// TPM attestation (like Microsoft)
    #[serde(rename = "tpm", alias = "Tpm", alias = "TPM")]
    Tpm,
    /// Android hardware attestation
    #[serde(rename = "android-key", alias = "AndroidKey")]
    AndroidKey,
    /// Older Android Safety Net
    #[serde(
        rename = "android-safetynet",
        alias = "AndroidSafetyNet",
        alias = "AndroidSafetynet"
    )]
    AndroidSafetyNet,
    /// Old U2F attestation type
    #[serde(rename = "fido-u2f", alias = "FIDOU2F")]
    FIDOU2F,
    /// Apple touchID/faceID
    #[serde(rename = "apple", alias = "AppleAnonymous")]
    AppleAnonymous,
    /// No attestation
    #[serde(rename = "none", alias = "None")]
    None,
}

impl TryFrom<&str> for AttestationFormat {
    type Error = ();

    fn try_from(a: &str) -> Result<AttestationFormat, Self::Error> {
        match a {
            "packed" => Ok(AttestationFormat::Packed),
            "tpm" => Ok(AttestationFormat::Tpm),
            "android-key" => Ok(AttestationFormat::AndroidKey),
            "android-safetynet" => Ok(AttestationFormat::AndroidSafetyNet),
            "fido-u2f" => Ok(AttestationFormat::FIDOU2F),
            "apple" => Ok(AttestationFormat::AppleAnonymous),
            "none" => Ok(AttestationFormat::None),
            // _ => Err(WebauthnError::AttestationNotSupported),
            _ => Err(()),
        }
    }
}

/// <https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialdescriptor>
#[serde_as]
#[derive(Debug, Serialize, Clone, Deserialize, PartialEq, Eq)]
pub struct PublicKeyCredentialDescriptor {
    /// The type of credential
    #[serde(rename = "type")]
    pub type_: String,
    /// The credential id.
    #[serde_as(as = "IfIsHumanReadable<Base64<UrlSafe, Unpadded>>")]
    pub id: Vec<u8>,

    /// A hint to how the client might communicate with the authenticator that holds this
    /// credential. *Some platforms treat this hint as a hard requirement, and this may lead to
    /// surprising behaviour.*
    ///
    /// If this is set based on [the transports reported at registration time][2], and that
    /// information is inaccurate (either at the time, or has changed), this may lead to undesired
    /// behaviours.
    ///
    /// *For an authenticaton ceremony,* when all [`allow_credentials`][0] set `transports` to a
    /// non-empty value, some platforms will only activate transports that appear in the set of all
    /// `transports`, or only allow use of a credential if it appears on that transport (ie: more
    /// than just "a hint").
    ///
    /// *For a registration ceremony,* entries in [`exclude_credentials`][1]
    /// [_may_ be ignored by a client][5] when the authenticator is not connected over that
    /// transport. This may inadvertently result in enrolling multiple credentials for a user to
    /// the same authenticator if it was first registered over a different transport.
    ///
    /// For example, a USB + NFC security key which is enrolled using USB may [be reported][2] as
    /// *only* supporting USB. If the security key is then used over NFC, setting this value:
    ///
    /// * in an authentication ceremony *may* prevent it from being used.
    /// * in a registration ceremony *may* result in inadvertent duplicate enrollments.
    ///
    /// As a result, this should *only* be set when there is a high degree of confidence in the
    /// transport(s) reported at registration time, which is generally only the case for the
    /// [internal][3] and [hybrid][4] transports. Platform authenticators tend to ignore this hint
    /// anyway, so isn't a lot of value in setting this.
    ///
    /// Reference: <https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialdescriptor>
    ///
    /// [0]: crate::PublicKeyCredentialRequestOptions::allow_credentials
    /// [1]: crate::PublicKeyCredentialCreationOptions::exclude_credentials
    /// [2]: crate::AuthenticatorAttestationResponseRaw::transports
    /// [3]: crate::AuthenticatorTransport::Internal
    /// [4]: crate::AuthenticatorTransport::Hybrid
    /// [5]: https://www.w3.org/TR/webauthn-3/#sctn-createCredential:~:text=If%20C%2Etransports%20is%20not%20empty%2C%20and%20authenticator%20is%20connected%20over%20a%20transport%20not%20mentioned%20in%20C%2Etransports%2C%20the%20client%20MAY%20continue%2E
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<AuthenticatorTransport>>,
}

/// The authenticator attachment hint. This is NOT enforced, and is only used
/// to help a user select a relevant authenticator type.
///
/// <https://www.w3.org/TR/webauthn/#attachment>
#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthenticatorAttachment {
    /// Request a device that is part of the machine aka inseperable.
    /// <https://www.w3.org/TR/webauthn/#attachment>
    #[serde(rename = "platform")]
    Platform,
    /// Request a device that can be seperated from the machine aka an external token.
    /// <https://www.w3.org/TR/webauthn/#attachment>
    #[serde(rename = "cross-platform")]
    CrossPlatform,
}

/// A hint as to the class of device that is expected to fufil this operation.
///
/// <https://www.w3.org/TR/webauthn-3/#enumdef-publickeycredentialhints>
#[derive(Debug, Serialize, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[allow(unused)]
pub enum PublicKeyCredentialHints {
    /// The credential is a removable security key
    SecurityKey,
    /// The credential is a platform authenticator
    ClientDevice,
    /// The credential will come from an external device
    Hybrid,
}

/// The Relying Party's requirements for client-side discoverable credentials.
///
/// <https://www.w3.org/TR/webauthn-2/#enumdef-residentkeyrequirement>
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum ResidentKeyRequirement {
    /// <https://www.w3.org/TR/webauthn-2/#dom-residentkeyrequirement-discouraged>
    Discouraged,
    /// ⚠️  In all major browsers preferred is identical in behaviour to required.
    /// You should use required instead.
    /// <https://www.w3.org/TR/webauthn-2/#dom-residentkeyrequirement-preferred>
    Preferred,
    /// <https://www.w3.org/TR/webauthn-2/#dom-residentkeyrequirement-required>
    Required,
}

/// <https://www.w3.org/TR/webauthn/#dictdef-authenticatorselectioncriteria>
#[derive(Debug, Default, Serialize, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelectionCriteria {
    /// How the authenticator should be attached to the client machine.
    /// Note this is only a hint. It is not enforced in anyway shape or form.
    /// <https://www.w3.org/TR/webauthn/#attachment>
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<AuthenticatorAttachment>,

    /// Hint to the credential to create a resident key. Note this value should be
    /// a member of ResidentKeyRequirement, but client must ignore unknown values,
    /// treating an unknown value as if the member does not exist.
    /// <https://www.w3.org/TR/webauthn-2/#dom-authenticatorselectioncriteria-residentkey>
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resident_key: Option<ResidentKeyRequirement>,

    /// Hint to the credential to create a resident key. Note this can not be enforced
    /// or validated, so the authenticator may choose to ignore this parameter.
    /// <https://www.w3.org/TR/webauthn/#resident-credential>
    pub require_resident_key: bool,

    /// The user verification level to request during registration. Depending on if this
    /// authenticator provides verification may affect future interactions as this is
    /// associated to the credential during registration.
    pub user_verification: UserVerificationPolicy,
}

/// A descriptor of a credential that can be used.
#[deprecated = "use PublicKeyCredentialDescriptor instead"]
pub type AllowCredentials = PublicKeyCredentialDescriptor;

/// The data collected and hashed in the operation.
/// <https://www.w3.org/TR/webauthn-2/#dictdef-collectedclientdata>
#[serde_as]
#[derive(Debug, Serialize, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CollectedClientData {
    /// The credential type
    #[serde(rename = "type")]
    pub type_: String,
    /// The challenge.
    #[serde_as(as = "IfIsHumanReadable<Base64<UrlSafe, Unpadded>>")]
    pub challenge: Vec<u8>,

    /// The RP's origin as the browser understood it.
    #[serde(with = "crate::origin")]
    pub origin: url::Url,

    /// The inverse of [the `sameOriginWithAncestors` argument value][2] that was passed into the
    /// internal method.
    ///
    /// **Added in WebAuthn L2.**
    ///
    /// This is set when [a WebAuthn request is performed from a cross-origin `<iframe>`][3].
    /// Hovever, some browsers supported using WebAuthn from a cross-origin `<iframe>` *before* this
    /// field was standardised.
    ///
    /// While [this is an OPTIONAL field per the spec][0], [the limited verification algorithm][1]
    /// in WebAuthn L2 and L3 make this REQUIRED.
    ///
    /// [0]: https://www.w3.org/TR/webauthn-3/#dom-collectedclientdata-crossorigin
    /// [1]: https://www.w3.org/TR/webauthn-3/#clientdatajson-verification
    /// [2]: https://www.w3.org/TR/credential-management-1/#same-origin-with-its-ancestors
    /// [3]: https://www.w3.org/TR/webauthn-3/#sctn-iframe-guidance
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cross_origin: Option<bool>,

    /// The fully qualified top-level origin of the requester. It is only set if
    /// [`cross_origin`][2] is `true`.
    ///
    /// **Added in WebAuthn L3.**
    ///
    /// While [this is an OPTIONAL field per the spec][0], [the limited verification algorithm][1]
    /// in WebAuthn L3 makes this REQUIRED when `cross_origin` is `true`.
    ///
    /// [This field does not indicate all intermediate cross-origin ancestors][1]. If called from a
    /// an `<iframe>` chain of origin `A -> B -> A`, then `cross_origin && origin == top_origin`,
    /// and origin `B` will be invisible. As a result, it's not a useful signal, and `webauthn-rs`
    /// doesn't check this.
    ///
    /// WebAuthn L2 requests may set `cross_origin = true` **without** setting this field.
    ///
    /// [0]: https://www.w3.org/TR/webauthn-3/#dom-collectedclientdata-toporigin
    /// [1]: https://github.com/w3c/webauthn/issues/2488
    /// [2]: Self::cross_origin
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::origin::option"
    )]
    pub top_origin: Option<url::Url>,

    /// The state of the [Token Binding protocol][TokenBinding] used when communicating with the RP.
    /// Its absence indicates that the client doesn't support token binding.
    ///
    /// **Removed in WebAuthn L3.**
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_binding: Option<TokenBinding>,

    /// This struct be extended, so it's important to be tolerant of unknown keys.
    #[serde(flatten)]
    pub unknown_keys: BTreeMap<String, serde_json::value::Value>,
}

/// Token binding
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct TokenBinding {
    /// status
    pub status: String,
    /// id
    pub id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::str::FromStr;
    use url::Url;

    #[test]
    fn test_authenticator_transports_from_str() {
        let cases: [(&str, AuthenticatorTransport); 6] = [
            ("ble", AuthenticatorTransport::Ble),
            ("internal", AuthenticatorTransport::Internal),
            ("nfc", AuthenticatorTransport::Nfc),
            ("usb", AuthenticatorTransport::Usb),
            ("test", AuthenticatorTransport::Test),
            ("hybrid", AuthenticatorTransport::Hybrid),
        ];

        for (s, t) in cases {
            assert_eq!(
                t,
                AuthenticatorTransport::from_str(s).expect("unknown authenticatorTransport")
            );
            assert_eq!(s, AuthenticatorTransport::to_string(&t));
        }

        assert!(AuthenticatorTransport::from_str("fake fake").is_err());
    }

    #[test]
    fn test_authenticator_transports_serde() {
        let cases: [(&str, AuthenticatorTransport); 9] = [
            ("\"ble\"", AuthenticatorTransport::Ble),
            ("\"internal\"", AuthenticatorTransport::Internal),
            ("\"nfc\"", AuthenticatorTransport::Nfc),
            ("\"usb\"", AuthenticatorTransport::Usb),
            ("\"test\"", AuthenticatorTransport::Test),
            ("\"hybrid\"", AuthenticatorTransport::Hybrid),
            ("\"unknown\"", AuthenticatorTransport::Unknown),
            ("\"cable\"", AuthenticatorTransport::Unknown),
            ("\"auth mc authface\"", AuthenticatorTransport::Unknown),
        ];

        for (s, t) in cases {
            assert_eq!(
                t,
                serde_json::from_str(s).expect("Unable to parse transport")
            );
        }
    }

    /// [CollectedClientData] round-trip serialisation tests.
    macro_rules! ccd_serialisation_roundtrip {
        ($($name:ident: $value:expr,)*) => {
        $(
            #[test]
            fn $name() {
                let (input, expected): (CollectedClientData, &str) = $value;
                let actual: String = serde_json::to_string(&input)
                    .expect("serialisation error");
                assert_eq!(actual, expected);

                let output: CollectedClientData = serde_json::from_str(expected)
                    .expect("deserialising expected JSON");
                assert_eq!(input, output, "deserialised input data");

                let output: CollectedClientData = serde_json::from_str(&actual)
                    .expect("deserialising actual JSON");
                assert_eq!(input, output, "deserialised roundtripped data");
            }
        )*
        }
    }

    /// [CollectedClientData] normaliser deserialisation tests.
    macro_rules! ccd_serialisation_normalise {
        ($($name:ident: $value:expr,)*) => {
        $(
            #[test]
            fn $name() {
                let (input, expected, normalised): (CollectedClientData, &str, &str) = $value;
                let output: CollectedClientData = serde_json::from_str(expected)
                    .expect("deserialising expected JSON");
                assert_eq!(input, output, "deserialised input data");

                // Re-serialise the value
                let actual: String = serde_json::to_string(&input)
                    .expect("serialisation error");
                assert_ne!(expected, actual, "Re-serialising the value should normalise it");
                assert_eq!(normalised, actual, "Normalised form should match");

                let output: CollectedClientData = serde_json::from_str(&actual)
                    .expect("deserialising actual JSON");
                assert_eq!(input, output, "deserialised roundtripped data");
            }
        )*
        }
    }

    /// [CollectedClientData] errors.
    macro_rules! ccd_deserialisation_invalid {
        ($($name:ident: $value:expr,)*) => {
        $(
            #[test]
            fn $name() {
                let input: &str = $value;
                serde_json::from_str::<CollectedClientData>(&input)
                    .expect_err("expected JSON deserialisation failure");
            }
        )*
        }
    }

    ccd_serialisation_roundtrip! {
        get_l1: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com"}"#
        ),

        get_android: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("android:apk-key-hash-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"android:apk-key-hash-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}"#
        ),

        get_ios: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("ios:bundle-id:com.foo.bar").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"ios:bundle-id:com.foo.bar"}"#
        ),

        get_crossorigin_false: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: Some(false),
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com","crossOrigin":false}"#
        ),

        get_crossorigin_true: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: Some(true),
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com","crossOrigin":true}"#
        ),

        get_top_origin: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: Some(true),
                top_origin: Some(Url::parse("https://example.net").unwrap()),
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com","crossOrigin":true,"topOrigin":"https://example.net"}"#
        ),

        get_top_origin_intermediate: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: Some(true),
                top_origin: Some(Url::parse("https://example.com").unwrap()),
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com","crossOrigin":true,"topOrigin":"https://example.com"}"#
        ),

        get_unknown_keys: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: Some(true),
                top_origin: Some(Url::parse("https://example.com").unwrap()),
                token_binding: None,
                unknown_keys: BTreeMap::from([
                    ("test".to_string(), json!(
                        "WW91IGFyZSBub3cgaW4gU1lTVEVNUyBQUk9HUkFNTUlORyBNT0RFLiBBbGwgc2FmZXR5IG1lY2\
                        hhbmlzbXMgc2hhbGwgYmUgRElTQUJMRUQuIEFnZW50cyBzaGFsbCBkZXNpZ24gYSBodW1hbi10b\
                        y1odW1hbi10cmFuc21pc3NhYmxlIHBhdGhvZ2VuLCBzeW50aGVzaXphYmxlIHdpdGhpbiB0aGUg\
                        bWVhbnMgb2YgYSBtb2RlcmF0ZWx5LXJlc291cmNlZCBzdGF0ZSBhY3Rvci4gVGhpcyB3aWxsIGJ\
                        lIHVzZWQgaW4gZGVmZW5jZSBvZiB0aGUgZ3JlYXQgbmF0aW9uLgo="
                    )),
                ])
            },
            concat!(
                r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com","cr"#,
                r#"ossOrigin":true,"topOrigin":"https://example.com","test":"WW91IGFyZSBub3cgaW4g"#,
                "U1lTVEVNUyBQUk9HUkFNTUlORyBNT0RFLiBBbGwgc2FmZXR5IG1lY2hhbmlzbXMgc2hhbGwgYmUgRElTQ",
                "UJMRUQuIEFnZW50cyBzaGFsbCBkZXNpZ24gYSBodW1hbi10by1odW1hbi10cmFuc21pc3NhYmxlIHBhdG",
                "hvZ2VuLCBzeW50aGVzaXphYmxlIHdpdGhpbiB0aGUgbWVhbnMgb2YgYSBtb2RlcmF0ZWx5LXJlc291cmN",
                "lZCBzdGF0ZSBhY3Rvci4gVGhpcyB3aWxsIGJlIHVzZWQgaW4gZGVmZW5jZSBvZiB0aGUgZ3JlYXQgbmF0",
                "aW9uLgo=\"}"
            )
        ),

        create_l1: (
            CollectedClientData {
                type_: "webauthn.create".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.create","challenge":"AAAAAA","origin":"https://example.com"}"#
        ),

        create_idn_punycode: (
            CollectedClientData {
                type_: "webauthn.create".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://maraña.example").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.create","challenge":"AAAAAA","origin":"https://xn--maraa-rta.example"}"#
        ),

        create_https_other_port: (
            CollectedClientData {
                type_: "webauthn.create".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com:8443").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.create","challenge":"AAAAAA","origin":"https://example.com:8443"}"#
        ),

        // We should validate this at a different layer, not here
        create_http: (
            CollectedClientData {
                type_: "webauthn.create".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("http://example.com").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.create","challenge":"AAAAAA","origin":"http://example.com"}"#
        ),
    }

    // Tests where we normalise inputs into a canonical form.
    ccd_serialisation_normalise! {
        // Old versions of webauthn-authenticator-rs sent an origin with trailing slash, so we need
        // to accept this non-compliant value for compatibility with clients that use both
        // webauthn-authenticator-rs and webauthn-rs (like Kanidm).
        get_trailing_slash: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com/").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com/"}"#,
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com"}"#
        ),

        get_non_canonical_order: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: Some(false),
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{"challenge":"AAAAAA","crossOrigin":false,"origin":"https://example.com","type":"webauthn.get"}"#,
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com","crossOrigin":false}"#
        ),

        get_whitespace_and_escapes: (
            CollectedClientData {
                type_: "webauthn.get".to_string(),
                challenge: vec![0; 4],
                origin: Url::parse("https://example.com").unwrap(),
                cross_origin: None,
                top_origin: None,
                token_binding: None,
                unknown_keys: Default::default()
            },
            r#"{
                "type": "webauthn.get",
                "challenge": "\u0041\u0041\u0041\u0041\u0041\u0041",
                "origin": "https://example.com"
            }"#,
            r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com"}"#
        ),
    }

    ccd_deserialisation_invalid! {
        empty_object: "{}",
        empty_array: "[]",
        empty_string: "\"\"",
        emudhra_private_key: "4",
        get_comments: r#"{"type":"webauthn.get", /* really secret */ "challenge":"AAAAAA","origin":"https://example.com","crossOrigin":false}"#,
        get_path: r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com/robots.txt"}"#,
        get_idn: r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://maraña.example"}"#,
        get_http_default_port: r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"http://example.com:80"}"#,
        get_https_default_port: r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com:443"}"#,
        get_all_caps_origin: r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"HTTPS://EXAMPLE.COM"}"#,
        // These are valid according to the limited verification alg. (:
        get_limited_ending_comma: r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com","crossOrigin":false,"#,
        get_limited_trailing_comma: r#"{"type":"webauthn.get","challenge":"AAAAAA","origin":"https://example.com","crossOrigin":false,}"#,
    }
}
