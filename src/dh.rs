use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use anyhow::{bail, Context, Result};
use hkdf::Hkdf;
use num_bigint::BigUint;
use rand::RngCore;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// RFC 2409 Section 6.2 Second Oakley Group (1024-bit MODP prime, generator 2).
const IETF1024_PRIME_HEX: &str = "\
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381\
FFFFFFFFFFFFFFFF";

const GROUP_BYTES: usize = 128;

/// Session transport cipher negotiated in `OpenSession`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub enum SessionCipher {
    Plain,
    DhAes128 { aes_key: [u8; 16] },
}

impl SessionCipher {
    /// Negotiates `dh-ietf1024-sha256-aes128-cbc-pkcs7` from the client's public value
    /// (big-endian bytes). Returns the server's public key bytes and session cipher.
    pub fn negotiate_dh(client_pub_bytes: &[u8]) -> Result<(Vec<u8>, Self)> {
        // libsecret often encodes unsigned 1024-bit DH keys as 129 bytes with a leading 0x00.
        let mut stripped = client_pub_bytes;
        while stripped.first() == Some(&0) {
            stripped = &stripped[1..];
        }
        if stripped.is_empty() || stripped.len() > GROUP_BYTES {
            bail!("invalid DH client public key length");
        }
        let p = BigUint::parse_bytes(IETF1024_PRIME_HEX.as_bytes(), 16)
            .context("parsing RFC 2409 prime")?;
        let g = BigUint::from(2u32);
        let client_pub = BigUint::from_bytes_be(stripped);
        if client_pub <= BigUint::from(1u32) || client_pub >= &p - BigUint::from(1u32) {
            bail!("invalid DH client public key value");
        }

        // Generate 1024-bit private exponent in [2, p - 2].
        let mut priv_bytes = [0u8; GROUP_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut priv_bytes);
        let priv_exp = BigUint::from_bytes_be(&priv_bytes);
        priv_bytes.zeroize();

        let server_pub = g.modpow(&priv_exp, &p);
        let shared = client_pub.modpow(&priv_exp, &p);

        // Left-pad shared secret to 128 bytes as required by Secret Service / libsecret.
        let mut shared_raw = shared.to_bytes_be();
        let mut ikm = [0u8; GROUP_BYTES];
        if shared_raw.len() > GROUP_BYTES {
            shared_raw.zeroize();
            bail!("unexpected DH shared secret size");
        }
        let pad = GROUP_BYTES - shared_raw.len();
        ikm[pad..].copy_from_slice(&shared_raw);
        shared_raw.zeroize();

        // HKDF-SHA256 with NULL salt and empty info -> 16-byte AES-128 key.
        let hk = Hkdf::<Sha256>::new(None, &ikm);
        ikm.zeroize();
        let mut aes_key = [0u8; 16];
        hk.expand(&[], &mut aes_key)
            .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;

        // Left-pad server public key to match libsecret/gnome-keyring wire form.
        let pub_raw = server_pub.to_bytes_be();
        let mut pub_out = vec![0u8; GROUP_BYTES];
        let pub_pad = GROUP_BYTES.saturating_sub(pub_raw.len());
        pub_out[pub_pad..].copy_from_slice(&pub_raw);

        Ok((pub_out, Self::DhAes128 { aes_key }))
    }

    /// Encrypts a plaintext secret for return in `Secret { session, parameters, value, content_type }`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        match self {
            Self::Plain => Ok((Vec::new(), plaintext.to_vec())),
            Self::DhAes128 { aes_key } => {
                let mut iv = [0u8; 16];
                rand::rngs::OsRng.fill_bytes(&mut iv);
                let cipher = Aes128CbcEnc::new(aes_key.into(), &iv.into());
                let ct = cipher.encrypt_padded_vec::<Pkcs7>(plaintext);
                Ok((iv.to_vec(), ct))
            }
        }
    }

    /// Decrypts a received `Secret` value using its session parameters.
    pub fn decrypt(&self, parameters: &[u8], value: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Plain => Ok(value.to_vec()),
            Self::DhAes128 { aes_key } => {
                let iv: [u8; 16] = parameters
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("expected 16-byte AES-128-CBC IV"))?;
                let cipher = Aes128CbcDec::new(aes_key.into(), &iv.into());
                cipher
                    .decrypt_padded_vec::<Pkcs7>(value)
                    .map_err(|_| anyhow::anyhow!("failed to decrypt Secret Service payload"))
            }
        }
    }
}
