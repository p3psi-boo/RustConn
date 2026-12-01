use std::num::NonZeroU32;

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{ConcatenatingMul, CtEq, Odd, Resize};
use ring::digest::{self, SHA256, SHA512};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA512};
use ring::rand::{SecureRandom, SystemRandom};
use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::super::VncClientError;

type SrpInteger = crypto_bigint::BoxedUint;

const OPTIONS: &[u8] = b"mda=SHA-512";
const MAX_ITERATIONS: u64 = 1_000_000;
const MAX_MESSAGE_LEN: usize = 0x8000;

const TRUSTED_GROUPS: &[(&str, u8)] = &[
    (
        concat!(
            "ac6bdb41324a9a9bf166de5e1389582faf72b6651987ee07fc3192943db56050",
            "a37329cbb4a099ed8193e0757767a13dd52312ab4b03310dcd7f48a9da04fd50",
            "e8083969edb767b0cf6095179a163ab3661a05fbd5faaae82918a9962f0b93b8",
            "55f97993ec975eeaa80d740adbf4ff747359d041d5c33ea71d281e446b14773b",
            "ca97b43a23fb801676bd207a436c6481f1d2b9078717461a5b9d32e688f87748",
            "544523b524b0d57d5ea77a2775d2ecfa032cfbdbf52fb3786160279004e57ae6",
            "af874e7303ce53299ccc041c7bc308d82a5698f3a8d0c38271ae35f8e9dbfbb6",
            "94b5c803d89f7ae435de236d525f54759b65e372fcd68ef20fa7111f9e4aff73",
        ),
        2,
    ),
    (
        concat!(
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74",
            "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437",
            "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed",
            "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05",
            "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb",
            "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b",
            "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718",
            "3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33",
            "a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7",
            "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864",
            "d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2",
            "08e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff",
        ),
        5,
    ),
    (
        concat!(
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74",
            "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437",
            "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed",
            "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05",
            "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb",
            "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b",
            "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718",
            "3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33",
            "a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7",
            "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864",
            "d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2",
            "08e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d7",
            "88719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8",
            "dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2",
            "233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa9",
            "93b4ea988d8fddc186ffb7dc90a6c08f4df435c934063199ffffffffffffffff",
        ),
        5,
    ),
];

pub(crate) async fn authenticate_srp(
    tcp: &mut TcpStream,
    username: &str,
    password: &SecretString,
) -> Result<Zeroizing<[u8; 16]>, VncClientError> {
    let rng = SystemRandom::new();
    let mut random = Zeroizing::new([0; 64]);
    let username_len =
        u16::try_from(username.len()).map_err(|_| srp_error("User name is too long"))?;
    fill_random(&rng, &mut random[..16])?;
    let mut request = Vec::with_capacity(23 + username.len());
    request.extend_from_slice(&username_len.to_be_bytes());
    request.extend_from_slice(username.as_bytes());
    request.extend_from_slice(&[0, 0, 0, 0, 16]);
    request.extend_from_slice(&random[..16]);
    send_fields(tcp, &request).await?;
    tracing::debug!("Apple VNC SRP initial request sent");

    let challenge = read_fields(tcp).await?;
    tracing::debug!("Apple VNC SRP challenge received");
    if challenge.len() == 1 {
        return Err(srp_error("The server rejected the user name"));
    }
    let challenge = Challenge::parse(&challenge)?;
    fill_random(&rng, &mut random[..])?;
    let private = Zeroizing::new(SrpInteger::from_be_slice_truncated(&*random, 512));
    let response = challenge.respond(password, &private)?;

    fill_random(&rng, &mut random[..16])?;
    let mut evidence = Zeroizing::new(Vec::with_capacity(
        response.public.len() + 2 + 1 + response.proof.len() + 2 + OPTIONS.len() + 1 + 16,
    ));
    evidence.extend_from_slice(&(response.public.len() as u16).to_be_bytes());
    evidence.extend_from_slice(&response.public);
    evidence.push(response.proof.len() as u8);
    evidence.extend_from_slice(&response.proof[..]);
    evidence.extend_from_slice(&(OPTIONS.len() as u16).to_be_bytes());
    evidence.extend_from_slice(OPTIONS);
    evidence.push(16);
    evidence.extend_from_slice(&random[..16]);
    send_fields(tcp, &evidence).await?;
    tracing::debug!("Apple VNC SRP client proof sent");

    let confirmation = read_fields(tcp).await?;
    let key = response.finish(&confirmation)?;
    tracing::debug!("Apple VNC SRP server proof verified");
    Ok(key)
}

struct Challenge<'a> {
    prime: &'a [u8],
    generator: &'a [u8],
    salt: &'a [u8],
    server_public: &'a [u8],
    iterations: NonZeroU32,
}

impl<'a> Challenge<'a> {
    fn parse(message: &'a [u8]) -> Result<Self, VncClientError> {
        let mut fields = Fields::unwrap(message)?;
        if fields.take(1)? != [0] {
            return Err(srp_error("Unexpected server challenge step"));
        }
        let prime = fields.mpi()?;
        let generator = fields.mpi()?;
        let salt = fields.opaque()?;
        let server_public = fields.mpi()?;
        let iterations = u64::from_be_bytes(fields.array()?);
        fields.utf8()?;
        fields.finish()?;

        let generator = trim_leading_zeroes(generator);
        if !TRUSTED_GROUPS.iter().any(|(group, g)| {
            generator == [*g] && prime.len() * 2 == group.len() && hex::encode(prime) == *group
        }) {
            return Err(srp_error("Server offered an untrusted group"));
        }
        let iterations = NonZeroU32::new(iterations as u32)
            .filter(|_| iterations <= MAX_ITERATIONS)
            .ok_or_else(|| srp_error("Unsupported PBKDF2 iteration count"))?;
        let server_public = trim_leading_zeroes(server_public);
        if server_public.len() > prime.len() {
            return Err(srp_error("Invalid server public key"));
        }
        Ok(Self {
            prime,
            generator,
            salt,
            server_public,
            iterations,
        })
    }

    fn respond(
        &self,
        password: &SecretString,
        private: &SrpInteger,
    ) -> Result<Response, VncClientError> {
        let width = self.prime.len();
        let bits = (width * 8) as u32;
        let prime = SrpInteger::from_be_slice_truncated(self.prime, bits);
        let server = SrpInteger::from_be_slice_truncated(self.server_public, bits);
        if bool::from(server.is_zero()) || server >= prime {
            return Err(srp_error("Invalid server public key"));
        }
        let params = BoxedMontyParams::new_vartime(
            Odd::new(prime)
                .into_option()
                .ok_or_else(|| srp_error("Expected an odd modulus"))?,
        );
        let generator = SrpInteger::from_be_slice_truncated(self.generator, bits);
        let padded_g = generator.to_be_bytes();
        let padded_b = server.to_be_bytes();
        let generator = BoxedMontyForm::new(generator, &params);
        let public = generator.pow(private).retrieve();
        if bool::from(public.is_zero()) {
            return Err(srp_error("Invalid client public key"));
        }
        let public = public.to_be_bytes();

        let k = SrpInteger::from_be_slice_truncated(&sha512(&[self.prime, &padded_g])[..], bits);
        let u = SrpInteger::from_be_slice_truncated(&sha512(&[&public, &padded_b])[..], 512);
        if bool::from(u.is_zero()) {
            return Err(srp_error("Invalid scrambling parameter"));
        }

        let mut stretched = Zeroizing::new([0; 128]);
        pbkdf2::derive(
            PBKDF2_HMAC_SHA512,
            self.iterations,
            self.salt,
            password.expose_secret().as_bytes(),
            &mut stretched[..],
        );
        let inner = sha512(&[b":", &stretched[..]]);
        let x = Zeroizing::new(SrpInteger::from_be_slice_truncated(
            &sha512(&[self.salt, &inner[..]])[..],
            512,
        ));

        let exponent = Zeroizing::new(u.concatenating_mul(&*x));
        let exponent = Zeroizing::new((&*exponent).resize_unchecked(1025));
        let exponent = Zeroizing::new(exponent.wrapping_add(private));
        let verifier = Zeroizing::new(generator.pow(&x));
        let masked_verifier = Zeroizing::new(BoxedMontyForm::new(k, &params).mul(&verifier));
        let base = Zeroizing::new(BoxedMontyForm::new(server, &params).sub(&masked_verifier));
        let shared = Zeroizing::new(base.pow_bounded_exp(&exponent, 1025));
        let shared = Zeroizing::new(shared.retrieve());
        let shared = Zeroizing::new(shared.to_be_bytes());
        let session = sha512(&[&shared]);

        let mut xor = sha512(&[self.prime]);
        for (n, g) in xor.iter_mut().zip(sha512(&[&padded_g]).iter()) {
            *n ^= g;
        }
        let proof = sha512(&[
            &xor[..],
            &sha512(&[])[..],
            self.salt,
            &public,
            &padded_b,
            &session[..],
        ]);
        Ok(Response {
            public,
            proof,
            session,
        })
    }
}

struct Response {
    public: Box<[u8]>,
    proof: Zeroizing<[u8; 64]>,
    session: Zeroizing<[u8; 64]>,
}

impl Response {
    fn finish(self, confirmation: &[u8]) -> Result<Zeroizing<[u8; 16]>, VncClientError> {
        if confirmation.len() == 1 {
            return Err(srp_error("Incorrect user name or password"));
        }
        let mut fields = Fields::unwrap(confirmation)?;
        let server_proof = fields.opaque()?;
        fields.opaque()?;
        fields.utf8()?;
        fields.take(4)?;
        fields.finish()?;

        let expected = sha512(&[&self.public, &self.proof[..], &self.session[..]]);
        if !bool::from(expected[..].ct_eq(server_proof)) {
            return Err(srp_error("Server proof did not match"));
        }
        let mut session_key = Zeroizing::new([0; 16]);
        session_key.copy_from_slice(&digest::digest(&SHA256, &self.session[..]).as_ref()[..16]);
        Ok(session_key)
    }
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn unwrap(message: &'a [u8]) -> Result<Self, VncClientError> {
        let mut fields = Self(message);
        if u32::from_be_bytes(fields.array()?) as usize != fields.0.len() {
            return Err(srp_error("Invalid field buffer length"));
        }
        Ok(fields)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], VncClientError> {
        let (field, rest) = self
            .0
            .split_at_checked(length)
            .ok_or_else(|| srp_error("Truncated field buffer"))?;
        self.0 = rest;
        Ok(field)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], VncClientError> {
        self.take(N)?
            .try_into()
            .map_err(|_| srp_error("Truncated field"))
    }

    fn mpi(&mut self) -> Result<&'a [u8], VncClientError> {
        let len = u16::from_be_bytes(self.array()?);
        self.take(usize::from(len))
    }

    fn opaque(&mut self) -> Result<&'a [u8], VncClientError> {
        let [len] = self.array()?;
        self.take(usize::from(len))
    }

    fn utf8(&mut self) -> Result<(), VncClientError> {
        std::str::from_utf8(self.mpi()?).map_err(|_| srp_error("Invalid UTF-8 field"))?;
        Ok(())
    }

    fn finish(self) -> Result<(), VncClientError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(srp_error("Unexpected trailing fields"))
        }
    }
}

async fn send_fields(tcp: &mut TcpStream, fields: &[u8]) -> Result<(), VncClientError> {
    let mut frame = Zeroizing::new(Vec::with_capacity(8 + fields.len()));
    let length = fields.len() as u32;
    frame.extend_from_slice(&(length + 4).to_be_bytes());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(fields);
    tcp.write_all(&frame).await?;
    Ok(())
}

async fn read_fields(tcp: &mut TcpStream) -> Result<Zeroizing<Vec<u8>>, VncClientError> {
    let len = tcp.read_u32().await? as usize;
    if !(1..MAX_MESSAGE_LEN).contains(&len) {
        return Err(srp_error("Invalid message length"));
    }
    let mut message = Zeroizing::new(vec![0; len]);
    tcp.read_exact(&mut message).await?;
    Ok(message)
}

fn sha512(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut context = digest::Context::new(&SHA512);
    for part in parts {
        context.update(part);
    }
    let mut output = Zeroizing::new([0; 64]);
    output.copy_from_slice(context.finish().as_ref());
    output
}

fn trim_leading_zeroes(bytes: &[u8]) -> &[u8] {
    &bytes[bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len())..]
}

fn fill_random(rng: &SystemRandom, bytes: &mut [u8]) -> Result<(), VncClientError> {
    rng.fill(bytes)
        .map_err(|_| VncClientError::IoError("Could not obtain Apple SRP randomness".into()))
}

fn srp_error(reason: &str) -> VncClientError {
    VncClientError::AuthenticationFailed(format!("Apple SRP: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::{
        BoxedMontyForm, BoxedMontyParams, Challenge, Fields, Odd, SecretString, SrpInteger,
        TRUSTED_GROUPS, VncClientError, authenticate_srp, read_fields, send_fields, sha512,
    };
    use ring::digest::{self, SHA256};
    use tokio::net::{TcpListener, TcpStream};

    const B: [u8; 8] = 12_345_678_901_234_567_890u64.to_be_bytes();

    #[test]
    fn rejects_public_keys_that_are_zero_modulo_prime() {
        let prime = hex::decode(TRUSTED_GROUPS[0].0).unwrap();
        let mut challenge = Challenge {
            prime: &prime,
            generator: &[0],
            salt: b"salt",
            server_public: &[2],
            iterations: std::num::NonZeroU32::MIN,
        };
        let private = SrpInteger::one_with_precision(64);
        let password = SecretString::from("secret");
        assert!(matches!(
            challenge.respond(&password, &private),
            Err(VncClientError::AuthenticationFailed(reason))
                if reason == "Apple SRP: Invalid client public key"
        ));
        challenge.generator = &[2];
        for server_public in [&[][..], prime.as_slice()] {
            challenge.server_public = server_public;
            assert!(matches!(
                challenge.respond(&password, &private),
                Err(VncClientError::AuthenticationFailed(reason))
                    if reason == "Apple SRP: Invalid server public key"
            ));
        }
    }

    struct TestServer {
        prime: Vec<u8>,
        verifier: BoxedMontyForm,
        public: Box<[u8]>,
    }

    impl TestServer {
        fn new(salt: &[u8], stretched: &[u8]) -> Self {
            let prime = hex::decode(TRUSTED_GROUPS[0].0).unwrap();
            let modulus = SrpInteger::from_be_slice_truncated(&prime, 2048);
            let generator = SrpInteger::from_be_slice_truncated(&[2], 2048);
            let multiplier = SrpInteger::from_be_slice_truncated(
                &sha512(&[&prime, &generator.to_be_bytes()])[..],
                2048,
            );
            let password_exponent = SrpInteger::from_be_slice_truncated(
                &sha512(&[salt, &sha512(&[b":", stretched])[..]])[..],
                512,
            );
            let params = BoxedMontyParams::new_vartime(Odd::new(modulus).into_option().unwrap());
            let generator = BoxedMontyForm::new(generator, &params);
            let verifier = generator.pow(&password_exponent);
            let private = SrpInteger::from_be_slice_truncated(&B, 64);
            let public = (BoxedMontyForm::new(multiplier, &params) * &verifier
                + generator.pow(&private))
            .retrieve()
            .to_be_bytes();
            Self {
                prime,
                verifier,
                public,
            }
        }

        fn verify(&self, salt: &[u8], public: &[u8], proof: &[u8]) -> ([u8; 64], [u8; 64]) {
            let u = SrpInteger::from_be_slice_truncated(&sha512(&[public, &self.public])[..], 512);
            let a = BoxedMontyForm::new(
                SrpInteger::from_be_slice_truncated(public, 2048),
                self.verifier.params(),
            );
            let b = SrpInteger::from_be_slice_truncated(&B, 64);
            let shared = (a * self.verifier.pow(&u)).pow(&b).retrieve().to_be_bytes();
            let key = sha512(&[&shared]);
            let g = SrpInteger::from_be_slice_truncated(&[2], 2048).to_be_bytes();
            let mut xor = sha512(&[&self.prime]);
            for (n, g) in xor.iter_mut().zip(sha512(&[&g]).iter()) {
                *n ^= g;
            }
            assert_eq!(
                proof,
                &sha512(&[
                    &xor[..],
                    &sha512(&[])[..],
                    salt,
                    public,
                    &self.public,
                    &key[..]
                ])[..]
            );
            (*key, *sha512(&[public, proof, &key[..]]))
        }
    }

    #[test]
    fn scripted_server_matches_corecrypto() {
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let server = TestServer::new(&salt, b"pass");
        let public = hex::decode(concat!(
            "00d618cf7b98426dba94dd75e5fb72eb5bf566111613458702d3881a941d71fea",
            "93e3b99fbed27b19b930273c54d4a20501df11c3404cf70e4279b95fd823f699d",
            "5dd56bf4fdb0930d960c0ac7ed6d68f039e5f3e408d7ec515289e8a7cdb3c4fd",
            "afd23775797f0ea913ac65bcf2a355c4d9901613a043e88a12f387d231f0a085",
            "13a96958f84bab3ec8bb7a4e829ea1e1d7e6526a5287ade2999c554e83f86e8ff",
            "2434dc563ff780a7290b8337e9900dbb2e2254ced2f72b238ce919e176a8de51b",
            "4274c3c00b04a8f659f21b3b173c4ae066dfc9d918681f4b8bd88d6d9c788166",
            "6070da65b9341d8e6825f88ce8eea4200221469784217a022365b73d3bc6",
        ))
        .unwrap();
        let proof = hex::decode(concat!(
            "58b2652f8f13660cbd4bbb6e9a4ced5365c4157391abb14c2e3197a85cdc5043",
            "f2a7b2990c4514a3a495945ed11e04f0843b18c029480f2fa2ff2fc831d33cf2",
        ))
        .unwrap();
        let (key, confirmation) = server.verify(&salt, &public, &proof);
        assert_eq!(
            hex::encode(key),
            concat!(
                "142259478ffa74a35f031cb832006aea488145181b637477ff3f1bd5d1f710c2b",
                "aab260232c8b3d1e0651f4d7a1f6c5ec20a32438925ee3c8f360cee7173baaf",
            )
        );
        assert_eq!(
            hex::encode(confirmation),
            concat!(
                "f3167a65a72e5f93c88c23a44094827f13cc90defa8570be117e06d1a504aefa4",
                "0396cb417d281e3931c89789679e28af448ed95a6bf9f646f8f00613f3b7d66",
            )
        );
    }

    #[tokio::test]
    async fn wire_exchange_derives_key_only_after_valid_server_proof() {
        let salt = std::array::from_fn::<_, 16, _>(|i| (i * 7) as u8);
        let iterations = std::num::NonZeroU32::new(1_000).unwrap();
        let mut stretched = [0; 128];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA512,
            iterations,
            &salt,
            b"secret",
            &mut stretched,
        );
        let fixture = TestServer::new(&salt, &stretched);
        let challenge = [
            &[0, 1, 0][..],
            &fixture.prime,
            &[0, 1, 2, 16],
            &salt,
            &[1, 0],
            &fixture.public,
            &u64::from(iterations.get()).to_be_bytes(),
            b"\x00\x0bmda=SHA-512",
        ]
        .concat();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for corrupt in [false, true] {
            let client = async {
                let mut tcp = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                authenticate_srp(&mut tcp, "kit", &SecretString::from("secret")).await
            };
            let server = async {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let initial = read_fields(&mut tcp).await.unwrap();
                assert_eq!(&initial[4..14], b"\x00\x03kit\x00\x00\x00\x00\x10");
                assert_eq!(initial.len(), 30);
                send_fields(&mut tcp, &challenge).await.unwrap();
                let evidence = read_fields(&mut tcp).await.unwrap();
                let mut fields = Fields::unwrap(&evidence).unwrap();
                let (key, mut confirmation) =
                    fixture.verify(&salt, fields.mpi().unwrap(), fields.opaque().unwrap());
                assert_eq!(fields.mpi().unwrap(), super::OPTIONS);
                assert_eq!(fields.opaque().unwrap().len(), 16);
                fields.finish().unwrap();
                if corrupt {
                    confirmation[0] ^= 1;
                }
                let confirmation = [&[64][..], &confirmation, &[16], &[0; 22]].concat();
                send_fields(&mut tcp, &confirmation).await.unwrap();
                digest::digest(&SHA256, &key)
            };
            let (result, key) = tokio::join!(client, server);
            if corrupt {
                assert!(matches!(
                    result,
                    Err(super::VncClientError::AuthenticationFailed(_))
                ));
            } else {
                assert_eq!(&result.unwrap()[..], &key.as_ref()[..16]);
            }
        }
    }
}
