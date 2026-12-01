use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use des::Des;
use md5::{Digest, Md5};
use rand::{Rng, SeedableRng};
use ring::rand::{SecureRandom, SystemRandom};
use rsa::Pkcs1v15Encrypt;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::super::{VncClientConfig, VncClientError};
use super::{record::AppleStream, srp::authenticate_srp};

type AuthRng = rand::rngs::StdRng;
type MacAuthPublicKey = rsa::RsaPublicKey;

const MAX_FAILURE_REASON: usize = 64 * 1024;
const MAX_RSA_RESPONSE: usize = 4096;
const MAX_DH_KEY_LEN: u16 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppleSecurityType {
    None = 1,
    VncDes = 2,
    AppleDh = 30,
    MacAuthRsa = 33,
    AppleSrp = 36,
}

pub(crate) struct AuthResult {
    pub(crate) security_type: AppleSecurityType,
    pub(crate) session_key: Option<Zeroizing<[u8; 16]>>,
    pub(crate) server_security_types: Vec<u8>,
}

pub(crate) async fn authenticate(
    tcp: &mut TcpStream,
    cfg: &VncClientConfig,
) -> Result<AuthResult, VncClientError> {
    let count = tcp.read_u8().await?;
    if count == 0 {
        return Err(read_failure_reason(tcp).await?);
    }
    let mut server_security_types = vec![0; usize::from(count)];
    tcp.read_exact(&mut server_security_types).await?;
    tracing::debug!(?server_security_types, "Apple VNC security types offered");
    let username = cfg.username.as_deref().filter(|name| !name.is_empty());
    let password = cfg
        .password
        .as_ref()
        .filter(|secret| !secret.expose_secret().is_empty());
    let offered = |kind: AppleSecurityType| server_security_types.contains(&(kind as u8));
    let keyed = [
        AppleSecurityType::MacAuthRsa,
        AppleSecurityType::AppleDh,
        AppleSecurityType::AppleSrp,
    ];

    let (security_type, session_key) = if let Some((kind, name, secret)) =
        username.zip(password).and_then(|(name, secret)| {
            keyed
                .into_iter()
                .find(|&kind| offered(kind))
                .map(|kind| (kind, name, secret))
        }) {
        tracing::debug!(security_type = ?kind, "Apple VNC security type selected");
        let key = match kind {
            AppleSecurityType::AppleSrp => {
                tcp.write_all(&[kind as u8]).await?;
                authenticate_srp(tcp, name, secret).await?
            }
            AppleSecurityType::MacAuthRsa => authenticate_rsa(tcp, name, secret).await?,
            AppleSecurityType::AppleDh => {
                tcp.write_all(&[kind as u8]).await?;
                authenticate_dh(tcp, name, secret).await?
            }
            _ => unreachable!(),
        };
        (kind, Some(key))
    } else if offered(AppleSecurityType::VncDes) {
        tracing::debug!(security_type = ?AppleSecurityType::VncDes, "Apple VNC security type selected");
        let password =
            password.ok_or_else(|| auth_error("VNC authentication requires a password"))?;
        tcp.write_all(&[AppleSecurityType::VncDes as u8]).await?;
        let mut challenge = [0; 16];
        tcp.read_exact(&mut challenge).await?;
        tcp.write_all(&des_response(challenge, password)).await?;
        (AppleSecurityType::VncDes, None)
    } else if keyed.into_iter().any(offered) {
        return Err(auth_error(
            "Apple VNC authentication requires a username and password",
        ));
    } else if offered(AppleSecurityType::None) {
        if username.is_some() || password.is_some() || server_security_types.len() != 1 {
            return Err(auth_error("Refusing to select unauthenticated VNC"));
        }
        tracing::debug!(security_type = ?AppleSecurityType::None, "Apple VNC security type selected");
        tcp.write_all(&[AppleSecurityType::None as u8]).await?;
        (AppleSecurityType::None, None)
    } else {
        return Err(VncClientError::UnsupportedSecurityType(format!(
            "{server_security_types:?}"
        )));
    };

    tracing::debug!(?security_type, "Apple VNC awaiting SecurityResult");
    if tcp.read_u32().await? != 0 {
        return Err(if keyed.contains(&security_type) {
            auth_error("Apple VNC server rejected authentication")
        } else {
            read_failure_reason(tcp).await?
        });
    }
    tracing::debug!(?security_type, "Apple VNC authentication complete");
    Ok(AuthResult {
        security_type,
        session_key,
        server_security_types,
    })
}

async fn read_failure_reason(tcp: &mut TcpStream) -> Result<VncClientError, VncClientError> {
    let length = tcp.read_u32().await? as usize;
    if length > MAX_FAILURE_REASON {
        return Err(VncClientError::ProtocolError(
            "VNC failure reason is too large".into(),
        ));
    }
    let mut reason = vec![0; length];
    tcp.read_exact(&mut reason).await?;
    Ok(match String::from_utf8(reason) {
        Ok(reason) if !reason.is_empty() => VncClientError::AuthenticationFailed(reason),
        _ => auth_error("VNC server rejected authentication"),
    })
}

fn des_response(mut challenge: [u8; 16], password: &SecretString) -> [u8; 16] {
    let mut key = Zeroizing::new([0; 8]);
    for (target, source) in key.iter_mut().zip(password.expose_secret().bytes()) {
        *target = source.reverse_bits();
    }
    let cipher = Des::new((&*key).into());
    for block in challenge.as_chunks_mut::<8>().0 {
        cipher.encrypt_block(block.into());
    }
    challenge
}

async fn authenticate_dh(
    tcp: &mut TcpStream,
    username: &str,
    password: &SecretString,
) -> Result<Zeroizing<[u8; 16]>, VncClientError> {
    let generator = tcp.read_u16().await?;
    let key_len = tcp.read_u16().await?;
    if generator < 2 || !(2..=MAX_DH_KEY_LEN).contains(&key_len) {
        return Err(auth_error("Invalid Apple DH group"));
    }
    let key_bits = u32::from(key_len) * 8;
    let key_len = usize::from(key_len);
    let mut bytes = vec![0; key_len];
    tcp.read_exact(&mut bytes).await?;
    let prime = BoxedUint::from_be_slice_truncated(&bytes, key_bits);
    tcp.read_exact(&mut bytes).await?;
    let server_public = BoxedUint::from_be_slice_truncated(&bytes, key_bits);
    tracing::debug!("Apple VNC DH group received");
    let one = BoxedUint::one_with_precision(key_bits);
    let group_upper = prime.wrapping_sub(&one);
    let generator = BoxedUint::from_be_slice_truncated(&generator.to_be_bytes(), key_bits);
    if prime <= one
        || generator >= group_upper
        || server_public <= one
        || server_public >= group_upper
    {
        return Err(auth_error("Invalid Apple DH parameters"));
    }
    let params = BoxedMontyParams::new_vartime(
        Odd::new(prime)
            .into_option()
            .ok_or_else(|| auth_error("Apple DH modulus must be odd"))?,
    );

    let mut random = Zeroizing::new(vec![0; key_len]);
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| random_error())?;
    let mut private = Zeroizing::new(BoxedUint::from_be_slice_truncated(&random, key_bits));
    if bool::from(private.is_zero()) {
        *private = one;
    }
    let client_public = BoxedMontyForm::new(generator, &params)
        .pow(&private)
        .retrieve()
        .to_be_bytes();
    let shared = Zeroizing::new(BoxedMontyForm::new(server_public, &params).pow(&private));
    let shared = Zeroizing::new(shared.retrieve());
    let shared = Zeroizing::new(shared.to_be_bytes());
    let start = shared
        .iter()
        .position(|&byte| byte != 0)
        .ok_or_else(|| auth_error("Invalid Apple DH shared secret"))?;
    let key = Zeroizing::new(Md5::digest(&shared[start..]).into());
    let mut response = Vec::with_capacity(128 + key_len);
    response.extend_from_slice(&encrypt_credentials(username, password, &key)?[..]);
    response.extend_from_slice(&client_public[client_public.len() - key_len..]);
    tcp.write_all(&response).await?;
    Ok(key)
}

async fn authenticate_rsa(
    tcp: &mut TcpStream,
    username: &str,
    password: &SecretString,
) -> Result<Zeroizing<[u8; 16]>, VncClientError> {
    tcp.write_all(b"\x21\x00\x00\x00\x0a\x01\x00RSA1\x00\x00\x00\x00")
        .await?;
    tracing::debug!("Apple VNC RSA1 capability request sent");
    let length = tcp.read_u32().await? as usize;
    if !(7..=MAX_RSA_RESPONSE).contains(&length) {
        return Err(auth_error("Invalid Apple RSA response length"));
    }
    let mut response = vec![0; length];
    tcp.read_exact(&mut response).await?;
    let der_length =
        u32::from_be_bytes([response[2], response[3], response[4], response[5]]) as usize;
    let der = response[6..]
        .get(..der_length)
        .ok_or_else(|| auth_error("Invalid Apple RSA key length"))?;
    let public_key = MacAuthPublicKey::from_public_key_der(der)
        .or_else(|_| MacAuthPublicKey::from_pkcs1_der(der))
        .map_err(|_| auth_error("Invalid Apple RSA public key"))?;
    tracing::debug!("Apple VNC RSA1 capability response parsed");

    let mut seed = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(&mut seed[..])
        .map_err(|_| random_error())?;
    let mut rng = AuthRng::from_seed(*seed);
    let mut key = Zeroizing::new([0; 16]);
    rng.fill_bytes(&mut key[..]);
    let encrypted_key = public_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, &key[..])
        .map_err(|_| auth_error("Apple RSA session key encryption failed"))?;
    let rsa_len = u16::try_from(encrypted_key.len())
        .map_err(|_| auth_error("Invalid Apple RSA ciphertext length"))?;
    let mut request = Vec::with_capacity(142 + usize::from(rsa_len));
    request.extend_from_slice(&(138 + u32::from(rsa_len)).to_be_bytes());
    request.extend_from_slice(b"\x01\x00RSA1\x00\x01");
    request.extend_from_slice(&encrypt_credentials(username, password, &key)?[..]);
    request.extend_from_slice(&rsa_len.to_le_bytes());
    request.extend_from_slice(&encrypted_key);
    tcp.write_all(&request).await?;
    tracing::debug!("Apple VNC RSA1 awaiting credential result");

    if tcp.read_u32().await? != 0 {
        return Err(auth_error("Apple RSA credentials rejected"));
    }
    Ok(key)
}

fn encrypt_credentials(
    username: &str,
    password: &SecretString,
    key: &[u8; 16],
) -> Result<Zeroizing<[u8; 128]>, VncClientError> {
    let mut credentials = Zeroizing::new([0; 128]);
    SystemRandom::new()
        .fill(&mut credentials[..])
        .map_err(|_| random_error())?;
    for (field, value) in credentials
        .as_chunks_mut::<64>()
        .0
        .iter_mut()
        .zip([username, password.expose_secret()])
    {
        let len = value.len().min(field.len() - 1);
        field[..len].copy_from_slice(&value.as_bytes()[..len]);
        field[len] = 0;
    }
    let cipher = Aes128::new(key.into());
    for block in credentials.as_chunks_mut::<16>().0 {
        cipher.encrypt_block(block.into());
    }
    Ok(credentials)
}

fn auth_error(reason: &str) -> VncClientError {
    VncClientError::AuthenticationFailed(reason.into())
}

fn random_error() -> VncClientError {
    VncClientError::IoError("Could not obtain Apple VNC authentication randomness".into())
}

pub(crate) async fn select_password_only_session(
    stream: &mut AppleStream,
    _allow_hp: bool,
) -> Result<(), VncClientError> {
    let length = usize::from(stream.read_u16_be().await?);
    if length < 10 {
        return Err(VncClientError::ProtocolError(
            "Invalid Apple session list length".into(),
        ));
    }
    let mut advertisement = vec![0; length];
    stream.read_exact(&mut advertisement).await?;
    if advertisement[..2] != [0, 1] {
        return Err(VncClientError::ProtocolError(
            "Unsupported Apple session list version".into(),
        ));
    }
    let action_mask = advertisement[5];
    let selection = if action_mask & 2 != 0 {
        1
    } else if action_mask & 1 != 0 {
        0
    } else {
        return Err(VncClientError::ProtocolError(
            "Apple server offered no console session".into(),
        ));
    };

    let mut request = [0; 74];
    request[..4].copy_from_slice(&[0, 72, 0, 1]);
    request[8] = selection;
    request[10..18].copy_from_slice(b"RustConn");
    stream.write_all(&request).await?;

    let length = usize::from(stream.read_u16_be().await?);
    if length < 3 {
        return Err(VncClientError::ProtocolError(
            "Invalid Apple session selection response length".into(),
        ));
    }
    let mut result = vec![0; length];
    stream.read_exact(&mut result).await?;
    if result[..3] != [0, 1, 0] {
        return Err(auth_error(
            "Apple server rejected the console session selection",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{AppleSecurityType, VncClientConfig, authenticate, encrypt_credentials};
    use aes::Aes128;
    use aes::cipher::{BlockCipherDecrypt, KeyInit};
    use secrecy::SecretString;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn credentials_are_randomly_padded_and_nul_terminated() {
        let key = [42; 16];
        let cipher = Aes128::new((&key).into());
        let password = SecretString::from("p".repeat(64));
        let mut credentials = encrypt_credentials("alice", &password, &key).unwrap();
        assert_ne!(
            *credentials,
            *encrypt_credentials("alice", &password, &key).unwrap()
        );
        for block in credentials.as_chunks_mut::<16>().0 {
            cipher.decrypt_block(block.into());
        }
        assert_eq!(&credentials[..6], b"alice\0");
        assert_eq!(&credentials[64..127], &[b'p'; 63]);
        assert_eq!(credentials[127], 0);
    }

    #[tokio::test]
    async fn selects_rsa1_when_mac_offers_srp_and_legacy_authentication() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = VncClientConfig::default()
            .with_username("viewer")
            .with_password("unused");
        let client = async {
            let mut tcp = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            assert!(authenticate(&mut tcp, &cfg).await.is_err());
        };
        let server = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(&[4, 30, 33, 36, 2]).await.unwrap();
            let mut request = [0; 15];
            tcp.read_exact(&mut request).await.unwrap();
            assert_eq!(
                &request,
                b"\x21\x00\x00\x00\x0a\x01\x00RSA1\x00\x00\x00\x00"
            );
        };
        tokio::join!(client, server);
    }

    #[tokio::test]
    async fn apple_security_result_has_no_failure_reason_field() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = VncClientConfig::default()
            .with_username("viewer")
            .with_password("unused");
        let client = async {
            let mut tcp = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            authenticate(&mut tcp, &cfg).await
        };
        let server = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(&[1, 30]).await.unwrap();
            assert_eq!(tcp.read_u8().await.unwrap(), 30);
            tcp.write_all(&[0, 2, 0, 2, 0, 23, 0, 4]).await.unwrap();
            tcp.read_exact(&mut [0; 130]).await.unwrap();
            tcp.write_u32(1).await.unwrap();
        };
        let (result, ()) = tokio::join!(client, server);
        assert!(matches!(
            result,
            Err(super::VncClientError::AuthenticationFailed(_))
        ));
    }

    #[tokio::test]
    async fn password_authentication_matches_des_wire_vector() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for password in ["password", "passwordEXTRA"] {
            let cfg = VncClientConfig::default().with_password(password);
            let client = async {
                let mut tcp = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                authenticate(&mut tcp, &cfg).await.unwrap()
            };
            let server = async {
                let (mut tcp, _) = listener.accept().await.unwrap();
                tcp.write_all(&[2, 1, 2]).await.unwrap();
                assert_eq!(tcp.read_u8().await.unwrap(), 2);
                tcp.write_all(&std::array::from_fn::<_, 16, _>(|i| i as u8))
                    .await
                    .unwrap();
                let mut response = [0; 16];
                tcp.read_exact(&mut response).await.unwrap();
                assert_eq!(hex::encode(response), "b866924125c8eebb9debc1db61c538e2");
                tcp.write_u32(0).await.unwrap();
            };
            let (result, ()) = tokio::join!(client, server);
            assert_eq!(result.security_type, AppleSecurityType::VncDes);
            assert_eq!(result.server_security_types, [1, 2]);
            assert!(result.session_key.is_none());
        }
    }
}
