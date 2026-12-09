//! WireGuard handshakes and transport packets.
//!
//! Tailscale's hybrid extension follows wireguard-go at 5d2f71d36889,
//! `device/noise-protocol.go` (MIT, WireGuard LLC).

use std::sync::Arc;

use blake2::digest::typenum::U16;
use blake2::digest::{KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use core_crypto::fastchacha::ChaChaPoly;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const HYBRID_CONSTRUCTION: &[u8] = b"Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
const KEM_PUBLIC_LEN: usize = 1184;
const KEM_KEY_FIELD_LEN: usize = KEM_PUBLIC_LEN + 16;
const KEM_CIPHERTEXT_FIELD_LEN: usize = 1088 + 16;
pub const HYBRID_INITIATION_LEN: usize = INITIATION_LEN + KEM_KEY_FIELD_LEN;
pub const HYBRID_RESPONSE_LEN: usize = RESPONSE_LEN + KEM_CIPHERTEXT_FIELD_LEN;
#[cfg(not(feature = "forkop-client-lite"))]
pub const TAILSCALE_RETRY_BIT: u32 = 1 << 31;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const TRANSPORT_HEADER_LEN: usize = 16;
const MAC_LEN: usize = 16;

pub const MSG_INITIATION: u8 = 1;
pub const MSG_RESPONSE: u8 = 2;
pub const MSG_COOKIE_REPLY: u8 = 3;
pub const MSG_TRANSPORT: u8 = 4;

/// Inclusive `lo..=hi` range for an AWG magic-header type word. Plain
/// WireGuard is the single-value range `N..=N` (types 1–4).
pub type HeaderRange = (u32, u32);

pub const HDR_INIT: HeaderRange = (MSG_INITIATION as u32, MSG_INITIATION as u32);
pub const HDR_RESPONSE: HeaderRange = (MSG_RESPONSE as u32, MSG_RESPONSE as u32);
pub const HDR_COOKIE: HeaderRange = (MSG_COOKIE_REPLY as u32, MSG_COOKIE_REPLY as u32);
pub const HDR_TRANSPORT: HeaderRange = (MSG_TRANSPORT as u32, MSG_TRANSPORT as u32);

/// `magicHeader.Generate()` (Leadaxe/wireguard-go device/magic-header.go):
/// uniform pick inside the inclusive range.
pub fn gen_type(range: HeaderRange) -> u32 {
    let (lo, hi) = range;
    debug_assert!(lo <= hi);
    if lo == hi {
        return lo;
    }
    let span = (hi - lo + 1) as u64;
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).expect("getrandom");
    lo + (u64::from_le_bytes(buf) % span) as u32
}

/// First 4 bytes of a datagram as the LE type word the device layer checks.
pub fn type_word(msg: &[u8]) -> Option<u32> {
    if msg.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes(msg[..4].try_into().expect("4 bytes")))
}

#[cfg(not(feature = "forkop-client-lite"))]
pub fn tailscale_type_word(msg: &[u8]) -> Option<u32> {
    let word = type_word(msg)?;
    match (word & !TAILSCALE_RETRY_BIT, msg.len()) {
        (1, HYBRID_INITIATION_LEN) | (2, HYBRID_RESPONSE_LEN) => Some(word & !TAILSCALE_RETRY_BIT),
        _ => Some(word),
    }
}

fn hash(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data).into()
}

/// `HASH(a || b)` — incremental, no intermediate buffer.
fn hash_concat(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// RFC 2104 HMAC over BLAKE2s-256 (block size 64); `hmac`-crate types built
/// on blake2's variable-core wrappers do not satisfy its `KeyInit` bounds.
fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&hash(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner_h = Blake2s256::new();
    inner_h.update(ipad);
    inner_h.update(data);
    let inner: [u8; 32] = inner_h.finalize().into();
    let mut outer_h = Blake2s256::new();
    outer_h.update(opad);
    outer_h.update(inner);
    outer_h.finalize().into()
}

/// `MAC(key, input)`: keyed BLAKE2s truncated to 16 bytes.
fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("mac key");
    Mac::update(&mut m, data);
    Mac::finalize(m).into_bytes().into()
}

/// One KDF step: `temp = HMAC(ck, data); ck' = HMAC(temp, 0x1)`.
fn mix_key(ck: &[u8; 32], data: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac(ck, data);
    let ck2 = hmac(&temp, &[0x01]);
    (temp, ck2)
}

/// `key = HMAC(temp, ck || 0x2)`.
fn key2(temp: &[u8; 32], ck: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 33];
    msg[..32].copy_from_slice(ck);
    msg[32] = 0x02;
    hmac(temp, &msg)
}

fn aead_seal(key: &[u8; 32], counter: u64, plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .expect("aead seal")
}

fn aead_open(key: &[u8; 32], counter: u64, ciphertext: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .ok()
}

/// `TAI64N()` — 12-byte timestamp; the +10 constant matches wireguard-go.
pub fn tai64n_now() -> [u8; 12] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut out = [0u8; 12];
    let secs = 0x4000_0000_0000_0000u64 + now.as_secs() + 10;
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&now.subsec_nanos().to_be_bytes());
    out
}

/// `HASH(LABEL_MAC1 || peer.static_public)` — the mac1 MAC key.
pub fn mac1_key(peer_static_public: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(LABEL_MAC1.len() + 32);
    buf.extend_from_slice(LABEL_MAC1);
    buf.extend_from_slice(peer_static_public);
    hash(&buf)
}

fn dh(sk_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> [u8; 32] {
    let sk = StaticSecret::from(*sk_bytes);
    let pk = PublicKey::from(*pub_bytes);
    sk.diffie_hellman(&pk).to_bytes()
}

fn handshake_dh(
    sk_bytes: &[u8; 32],
    pub_bytes: &[u8; 32],
    hybrid: bool,
) -> Result<[u8; 32], &'static str> {
    let shared = StaticSecret::from(*sk_bytes).diffie_hellman(&PublicKey::from(*pub_bytes));
    if hybrid && !shared.was_contributory() {
        return Err("non-contributory hybrid handshake public key");
    }
    Ok(shared.to_bytes())
}

fn initial_transcript(peer_public: &[u8; 32], hybrid: bool) -> ([u8; 32], [u8; 32]) {
    let construction = if hybrid {
        HYBRID_CONSTRUCTION
    } else {
        CONSTRUCTION
    };
    let chain_key = hash(construction);
    let transcript = hash_concat(&hash_concat(&chain_key, IDENTIFIER), peer_public);
    (chain_key, transcript)
}

fn decode_kem_key(raw: &[u8]) -> Result<EncapsulationKey<MlKem768Params>, &'static str> {
    let raw: [u8; KEM_PUBLIC_LEN] = raw.try_into().map_err(|_| "invalid ML-KEM key length")?;
    // FIPS 203's EncapsulationKey check: all packed coefficients must be canonical.
    let (coefficients, _) = raw[..KEM_PUBLIC_LEN - 32].as_chunks::<3>();
    if coefficients.iter().any(|chunk| {
        let low = u16::from(chunk[0]) | (u16::from(chunk[1] & 15) << 8);
        let high = u16::from(chunk[1] >> 4) | (u16::from(chunk[2]) << 4);
        low >= 3329 || high >= 3329
    }) {
        return Err("non-canonical ML-KEM public key");
    }
    let encoded: Encoded<EncapsulationKey<MlKem768Params>> = raw.into();
    Ok(EncapsulationKey::from_bytes(&encoded))
}

fn random_u32_nonzero() -> u32 {
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("getrandom");
        let v = u32::from_le_bytes(b);
        if v != 0 {
            return v;
        }
    }
}

fn random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("getrandom");
    b
}

/// Noise transcript and authentication data for an in-progress initiation.
pub struct Handshake {
    ck: [u8; 32],
    h: [u8; 32],
    e_priv: [u8; 32],
    our_static_priv: [u8; 32],
    kem_private: Option<Box<DecapsulationKey<MlKem768Params>>>,
    pub sender_index: u32,
    /// Built initiation message (mac1 present; mac2 filled after a cookie).
    initiation: Vec<u8>,
}

impl Handshake {
    pub fn initiation(&self) -> &[u8] {
        &self.initiation
    }

    /// The mac1 we sent — the AAD for a cookie reply addressed to us.
    pub fn mac1(&self) -> [u8; 16] {
        let end = self.initiation.len() - MAC_LEN;
        self.initiation[end - MAC_LEN..end].try_into().unwrap()
    }

    /// Fill mac2 into the initiation after a cookie reply arrives.
    pub fn set_cookie(&mut self, cookie: &[u8; 16]) {
        let offset = self.initiation.len() - MAC_LEN;
        let m2 = mac(cookie, &self.initiation[..offset]);
        self.initiation[offset..].copy_from_slice(&m2);
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.e_priv.zeroize();
        self.our_static_priv.zeroize();
    }
}

/// Build a handshake initiation with the supplied timestamp. A retry that
/// starts a new Noise attempt supplies a fresh timestamp. `type_word` is
/// the AWG magic header, or 1 for plain WireGuard.
pub fn build_initiation(
    our_static_priv: &[u8; 32],
    our_static_pub: &[u8; 32],
    peer_static_pub: &[u8; 32],
    cookie: Option<&[u8; 16]>,
    tai64n: &[u8; 12],
    type_word: u32,
) -> Handshake {
    build_initiation_with_mode(
        our_static_priv,
        our_static_pub,
        peer_static_pub,
        cookie,
        tai64n,
        type_word,
        false,
    )
    .expect("ordinary WireGuard initiation")
}

#[cfg(not(feature = "forkop-client-lite"))]
pub fn build_tailscale_initiation(
    our_static_priv: &[u8; 32],
    our_static_pub: &[u8; 32],
    peer_static_pub: &[u8; 32],
    cookie: Option<&[u8; 16]>,
    tai64n: &[u8; 12],
    hybrid: bool,
    retry: bool,
) -> Result<Handshake, &'static str> {
    let mut type_word = u32::from(MSG_INITIATION);
    if hybrid && retry {
        type_word |= TAILSCALE_RETRY_BIT;
    }
    build_initiation_with_mode(
        our_static_priv,
        our_static_pub,
        peer_static_pub,
        cookie,
        tai64n,
        type_word,
        hybrid,
    )
}

fn build_initiation_with_mode(
    our_static_priv: &[u8; 32],
    our_static_pub: &[u8; 32],
    peer_static_pub: &[u8; 32],
    cookie: Option<&[u8; 16]>,
    tai64n: &[u8; 12],
    type_word: u32,
    hybrid: bool,
) -> Result<Handshake, &'static str> {
    let sender_index = random_u32_nonzero();
    let e_priv = random_32();
    let e_pub = PublicKey::from(&StaticSecret::from(e_priv));

    let (ck0, mut h) = initial_transcript(peer_static_pub, hybrid);
    let expected_len = if hybrid {
        HYBRID_INITIATION_LEN
    } else {
        INITIATION_LEN
    };

    let mut msg = Vec::with_capacity(expected_len);
    msg.extend_from_slice(&type_word.to_le_bytes());
    msg.extend_from_slice(&sender_index.to_le_bytes());
    msg.extend_from_slice(e_pub.as_bytes());
    h = hash_concat(&h, e_pub.as_bytes());

    // es
    let (_, ck1) = mix_key(&ck0, e_pub.as_bytes());
    let (temp, ck2) = mix_key(&ck1, &handshake_dh(&e_priv, peer_static_pub, hybrid)?);
    let key = key2(&temp, &ck2);
    let kem_private = if hybrid {
        let (decapsulation, encapsulation) = MlKem768::generate(&mut rand_core::OsRng);
        let sealed = aead_seal(&key, 0, encapsulation.as_bytes().as_slice(), &h);
        msg.extend_from_slice(&sealed);
        h = hash_concat(&h, &sealed);
        Some(Box::new(decapsulation))
    } else {
        None
    };
    let enc_static = aead_seal(&key, u64::from(hybrid), our_static_pub, &h);
    debug_assert_eq!(enc_static.len(), 48);
    msg.extend_from_slice(&enc_static);
    h = hash_concat(&h, &enc_static);

    // ss
    let (temp, ck3) = mix_key(
        &ck2,
        &handshake_dh(our_static_priv, peer_static_pub, hybrid)?,
    );
    let key = key2(&temp, &ck3);
    let enc_ts = aead_seal(&key, 0, tai64n, &h);
    debug_assert_eq!(enc_ts.len(), 28);
    msg.extend_from_slice(&enc_ts);
    h = hash_concat(&h, &enc_ts);
    debug_assert_eq!(h.len(), 32);

    // mac1 / mac2
    let m1 = mac(&mac1_key(peer_static_pub), &msg);
    msg.extend_from_slice(&m1);
    let m2 = match cookie {
        Some(c) => mac(c, &msg),
        None => [0u8; 16],
    };
    msg.extend_from_slice(&m2);
    debug_assert_eq!(msg.len(), expected_len);

    Ok(Handshake {
        ck: ck3,
        h,
        e_priv,
        our_static_priv: *our_static_priv,
        kem_private,
        sender_index,
        initiation: msg,
    })
}

/// Process a handshake response; returns the transport session.
pub fn process_response(
    hs: &Handshake,
    msg: &[u8],
    our_static_pub: &[u8; 32],
    psk: Option<&[u8; 32]>,
) -> Result<Session, &'static str> {
    let kem_field_len = if hs.kem_private.is_some() {
        KEM_CIPHERTEXT_FIELD_LEN
    } else {
        0
    };
    if msg.len() != RESPONSE_LEN + kem_field_len {
        return Err("invalid handshake response length");
    }
    // The magic-header word was range-validated by the caller's demux.
    // Handshake response layout: [4..8] = responder's sender index,
    // [8..12] = receiver (our initiation sender index).
    let receiver_index = u32::from_le_bytes(msg[8..12].try_into().unwrap());
    if receiver_index != hs.sender_index {
        return Err("handshake response receiver index mismatch");
    }
    // mac1 is keyed by the *receiver's* static public — that is ours here.
    let mac1_offset = msg.len() - 2 * MAC_LEN;
    let expect = mac(&mac1_key(our_static_pub), &msg[..mac1_offset]);
    if msg[mac1_offset..mac1_offset + MAC_LEN] != expect {
        return Err("handshake response mac1 mismatch");
    }

    let mut e_r = [0u8; 32];
    e_r.copy_from_slice(&msg[12..44]);
    let enc_nothing = &msg[44 + kem_field_len..mac1_offset];

    let mut h = hash_concat(&hs.h, &e_r);
    let (_, ck1) = mix_key(&hs.ck, &e_r);
    // ee
    let hybrid = hs.kem_private.is_some();
    let (ee_temp, mut ck2) = mix_key(&ck1, &handshake_dh(&hs.e_priv, &e_r, hybrid)?);
    if let Some(kem_private) = &hs.kem_private {
        let sealed = &msg[44..44 + kem_field_len];
        let kem_key = key2(&ee_temp, &ck2);
        let raw = aead_open(&kem_key, 0, sealed, &h).ok_or("ML-KEM ciphertext decrypt failed")?;
        let ciphertext = Ciphertext::<MlKem768>::try_from(raw.as_slice())
            .map_err(|_| "invalid ML-KEM ciphertext length")?;
        let mut ss = kem_private
            .decapsulate(&ciphertext)
            .map_err(|_| "ML-KEM decapsulation failed")?;
        h = hash_concat(&h, sealed);
        (_, ck2) = mix_key(&ck2, ss.as_slice());
        ss.as_mut_slice().zeroize();
    }
    // se
    let (_, ck3) = mix_key(&ck2, &handshake_dh(&hs.our_static_priv, &e_r, hybrid)?);
    // psk (all-zero when absent)
    let zero_psk = [0u8; 32];
    let psk = psk.unwrap_or(&zero_psk);
    let (temp, ck4) = mix_key(&ck3, psk);

    let temp2 = key2(&temp, &ck4);
    let mut m3 = [0u8; 33];
    m3[..32].copy_from_slice(&temp2);
    m3[32] = 0x03;
    let key = hmac(&temp, &m3);
    h = hash_concat(&h, &temp2);

    let plain = aead_open(&key, 0, enc_nothing, &h).ok_or("response decrypt failed")?;
    if !plain.is_empty() {
        return Err("unexpected response payload");
    }
    h = hash_concat(&h, enc_nothing);
    let _ = h;

    // Data keys (initiator): sending = temp2', receiving = temp3'.
    let temp1 = hmac(&ck4, &[]);
    let send_key = hmac(&temp1, &[0x01]);
    let mut tail = [0u8; 33];
    tail[..32].copy_from_slice(&send_key);
    tail[32] = 0x02;
    let recv_key = hmac(&temp1, &tail);

    let remote_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    Ok(Session {
        local_index: hs.sender_index,
        remote_index,
        send_cipher: Arc::new(ChaChaPoly::new(&send_key)),
        recv_cipher: Arc::new(ChaChaPoly::new(&recv_key)),
        send_counter: 0,
        recv_max: 0,
        recv_any: false,
        recv_bitmap: [0u64; 32],
        awg_transport: HDR_TRANSPORT,
    })
}

/// Result of successfully consuming a handshake initiation as responder.
pub struct InitiationResult {
    pub timestamp: [u8; 12],
    pub sender_index: u32,
    pub sender_static_pub: [u8; 32],
    pub e_pub: [u8; 32],
    pub ck: [u8; 32],
    pub h: [u8; 32],
    kem_public: Option<Box<EncapsulationKey<MlKem768Params>>>,
}

impl InitiationResult {
    #[cfg(not(feature = "forkop-client-lite"))]
    pub fn is_hybrid(&self) -> bool {
        self.kem_public.is_some()
    }
}

/// Process an incoming handshake initiation as a responder.
pub fn process_initiation(
    our_static_priv: &[u8; 32],
    our_static_pub: &[u8; 32],
    msg: &[u8],
) -> Result<InitiationResult, &'static str> {
    if msg.len() < INITIATION_LEN {
        return Err("short handshake initiation");
    }
    process_initiation_with_mode(
        our_static_priv,
        our_static_pub,
        &msg[..INITIATION_LEN],
        false,
    )
}

#[cfg(not(feature = "forkop-client-lite"))]
pub fn process_tailscale_initiation(
    our_static_priv: &[u8; 32],
    our_static_pub: &[u8; 32],
    msg: &[u8],
) -> Result<InitiationResult, &'static str> {
    let hybrid = match msg.len() {
        INITIATION_LEN => false,
        HYBRID_INITIATION_LEN => true,
        _ => return Err("invalid Tailscale initiation length"),
    };
    process_initiation_with_mode(our_static_priv, our_static_pub, msg, hybrid)
}

fn process_initiation_with_mode(
    our_static_priv: &[u8; 32],
    our_static_pub: &[u8; 32],
    msg: &[u8],
    hybrid: bool,
) -> Result<InitiationResult, &'static str> {
    // Verify mac1: keyed by our static public key
    let mac1_offset = msg.len() - 2 * MAC_LEN;
    let m1 = mac(&mac1_key(our_static_pub), &msg[..mac1_offset]);
    if msg[mac1_offset..mac1_offset + MAC_LEN] != m1 {
        return Err("handshake initiation mac1 mismatch");
    }

    let sender_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    let mut e_pub = [0u8; 32];
    e_pub.copy_from_slice(&msg[8..40]);

    let (ck0, mut h) = initial_transcript(our_static_pub, hybrid);
    h = hash_concat(&h, &e_pub);
    let (_, ck1) = mix_key(&ck0, &e_pub);

    // es: DH(our_static_priv, e_pub)
    let (temp, ck2) = mix_key(&ck1, &handshake_dh(our_static_priv, &e_pub, hybrid)?);
    let key = key2(&temp, &ck2);
    let mut static_offset = 40;
    let kem_public = if hybrid {
        let sealed = &msg[static_offset..static_offset + KEM_KEY_FIELD_LEN];
        let raw = aead_open(&key, 0, sealed, &h).ok_or("ML-KEM public key decrypt failed")?;
        static_offset += KEM_KEY_FIELD_LEN;
        h = hash_concat(&h, sealed);
        Some(Box::new(decode_kem_key(&raw)?))
    } else {
        None
    };
    let timestamp_offset = static_offset + 48;
    let enc_static = &msg[static_offset..timestamp_offset];
    let plain_static = aead_open(&key, u64::from(hybrid), enc_static, &h)
        .ok_or("initiation static decrypt failed")?;
    if plain_static.len() != 32 {
        return Err("invalid decrypted static key length");
    }
    let mut sender_static_pub = [0u8; 32];
    sender_static_pub.copy_from_slice(&plain_static);
    h = hash_concat(&h, enc_static);

    // ss: DH(our_static_priv, sender_static_pub)
    let (temp, ck3) = mix_key(
        &ck2,
        &handshake_dh(our_static_priv, &sender_static_pub, hybrid)?,
    );
    let key_ts = key2(&temp, &ck3);
    let enc_ts = &msg[timestamp_offset..mac1_offset];
    let ts = aead_open(&key_ts, 0, enc_ts, &h).ok_or("initiation timestamp decrypt failed")?;
    let timestamp: [u8; 12] = ts.try_into().map_err(|_| "invalid initiation timestamp")?;
    h = hash_concat(&h, enc_ts);

    Ok(InitiationResult {
        timestamp,
        sender_index,
        sender_static_pub,
        e_pub,
        ck: ck3,
        h,
        kem_public,
    })
}

/// Build a handshake response as responder and return the response message
/// along with the derived transport session.
pub fn build_response(
    init_res: &InitiationResult,
    _our_static_priv: &[u8; 32],
    psk: Option<&[u8; 32]>,
    type_word: u32,
) -> (Vec<u8>, Session) {
    let r_sender_index = random_u32_nonzero();
    let e_priv = random_32();
    let e_pub = PublicKey::from(&StaticSecret::from(e_priv));

    let mut h = hash_concat(&init_res.h, e_pub.as_bytes());
    let (_, ck1) = mix_key(&init_res.ck, e_pub.as_bytes());

    // ee: DH(e_priv, init_res.e_pub)
    let (ee_temp, mut ck2) = mix_key(&ck1, &dh(&e_priv, &init_res.e_pub));
    let expected_len = if init_res.kem_public.is_some() {
        HYBRID_RESPONSE_LEN
    } else {
        RESPONSE_LEN
    };
    let mut msg = Vec::with_capacity(expected_len);
    msg.extend_from_slice(&type_word.to_le_bytes());
    msg.extend_from_slice(&r_sender_index.to_le_bytes());
    msg.extend_from_slice(&init_res.sender_index.to_le_bytes());
    msg.extend_from_slice(e_pub.as_bytes());
    if let Some(kem_public) = &init_res.kem_public {
        let (ciphertext, mut ss) = kem_public
            .encapsulate(&mut rand_core::OsRng)
            .expect("ML-KEM encapsulation");
        let kem_key = key2(&ee_temp, &ck2);
        let sealed = aead_seal(&kem_key, 0, ciphertext.as_slice(), &h);
        msg.extend_from_slice(&sealed);
        h = hash_concat(&h, &sealed);
        (_, ck2) = mix_key(&ck2, ss.as_slice());
        ss.as_mut_slice().zeroize();
    }

    // se: DH(e_priv, init_res.sender_static_pub)
    let (_, ck3) = mix_key(&ck2, &dh(&e_priv, &init_res.sender_static_pub));

    // psk
    let zero_psk = [0u8; 32];
    let psk = psk.unwrap_or(&zero_psk);
    let (temp, ck4) = mix_key(&ck3, psk);

    let temp2 = key2(&temp, &ck4);
    let mut m3 = [0u8; 33];
    m3[..32].copy_from_slice(&temp2);
    m3[32] = 0x03;
    let key = hmac(&temp, &m3);
    h = hash_concat(&h, &temp2);

    let enc_nothing = aead_seal(&key, 0, &[], &h);
    debug_assert_eq!(enc_nothing.len(), 16);
    h = hash_concat(&h, &enc_nothing);
    let _ = h;

    msg.extend_from_slice(&enc_nothing);

    // mac1: keyed by initiator's static public key
    let m1 = mac(&mac1_key(&init_res.sender_static_pub), &msg);
    msg.extend_from_slice(&m1);
    // mac2: 16 bytes of zero
    msg.extend_from_slice(&[0u8; 16]);
    debug_assert_eq!(msg.len(), expected_len);

    // Data keys (responder): sending = temp3', receiving = temp2'.
    let temp1 = hmac(&ck4, &[]);
    let send_key_initiator = hmac(&temp1, &[0x01]);
    let mut tail = [0u8; 33];
    tail[..32].copy_from_slice(&send_key_initiator);
    tail[32] = 0x02;
    let recv_key_initiator = hmac(&temp1, &tail);

    let session = Session {
        local_index: r_sender_index,
        remote_index: init_res.sender_index,
        send_cipher: Arc::new(ChaChaPoly::new(&recv_key_initiator)),
        recv_cipher: Arc::new(ChaChaPoly::new(&send_key_initiator)),
        send_counter: 0,
        recv_max: 0,
        recv_any: false,
        recv_bitmap: [0u64; 32],
        awg_transport: HDR_TRANSPORT,
    };

    (msg, session)
}

/// Valid transport counters stop below this (spec `REJECT_AFTER_MESSAGES`).
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13) - 1;
const RECV_WINDOW: u64 = 2048;

pub struct Session {
    pub local_index: u32,
    pub remote_index: u32,
    send_cipher: Arc<ChaChaPoly>,
    pub(super) recv_cipher: Arc<ChaChaPoly>,
    send_counter: u64,
    /// Highest accepted receive counter; bit `i` = counter `recv_max - i`.
    recv_max: u64,
    recv_any: bool,
    recv_bitmap: [u64; 32],
    /// AWG magic-header range for transport type words (plain WG: `4..=4`).
    awg_transport: HeaderRange,
}

struct TransportHeader {
    counter: u64,
    kind: u32,
    remote_index: u32,
}

impl TransportHeader {
    fn seal(
        &self,
        cipher: &ChaChaPoly,
        packet: &[u8],
        padded_len: usize,
        prefix_len: usize,
        msg: &mut Vec<u8>,
    ) {
        debug_assert!(padded_len >= packet.len());
        let payload_start = prefix_len + TRANSPORT_HEADER_LEN;
        msg.clear();
        msg.reserve(payload_start + padded_len + 16);
        msg.resize(prefix_len, 0);
        msg.extend_from_slice(&self.kind.to_le_bytes());
        msg.extend_from_slice(&self.remote_index.to_le_bytes());
        msg.extend_from_slice(&self.counter.to_le_bytes());
        msg.extend_from_slice(packet);
        msg.resize(payload_start + padded_len, 0);
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.counter.to_le_bytes());
        let tag = cipher.seal(&nonce, &[], &mut msg[payload_start..]);
        msg.extend_from_slice(&tag);
    }
}

/// An assigned transport nonce and its immutable key for exactly one seal.
/// The endpoint retains all session/rekey state.
pub(in crate::outbound) struct PreparedSeal {
    header: TransportHeader,
    cipher: Arc<ChaChaPoly>,
}

impl PreparedSeal {
    pub(in crate::outbound) fn seal(
        self,
        packet: &[u8],
        padded_len: usize,
        prefix_len: usize,
        msg: &mut Vec<u8>,
    ) {
        self.header
            .seal(&self.cipher, packet, padded_len, prefix_len, msg);
    }
}

impl Session {
    /// Switch the transport header to an AWG magic-header range.
    pub fn set_awg_transport(&mut self, range: HeaderRange) {
        self.awg_transport = range;
    }

    /// Seal one inner packet into a transport message (pads to 16 bytes).
    pub fn seal(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let pad = (16 - (packet.len() % 16)) % 16;
        let mut msg = Vec::new();
        self.seal_into(packet, packet.len() + pad, 0, &mut msg)
            .then_some(msg)
    }

    /// Seal in a reusable wire buffer, leaving room for the AWG prefix.
    pub fn seal_into(
        &mut self,
        packet: &[u8],
        padded_len: usize,
        prefix_len: usize,
        msg: &mut Vec<u8>,
    ) -> bool {
        let Some(header) = self.reserve_transport() else {
            return false;
        };
        header.seal(&self.send_cipher, packet, padded_len, prefix_len, msg);
        true
    }

    pub(super) fn can_seal_transport(&self) -> bool {
        self.send_counter <= REJECT_AFTER_MESSAGES
    }

    #[cfg(all(target_os = "linux", not(feature = "forkop-client-lite")))]
    pub(in crate::outbound) fn can_reserve_seals(&self, count: usize) -> bool {
        count == 0
            || self
                .send_counter
                .checked_add((count - 1) as u64)
                .is_some_and(|last| last <= REJECT_AFTER_MESSAGES)
    }

    fn reserve_transport(&mut self) -> Option<TransportHeader> {
        if !self.can_seal_transport() {
            return None;
        }
        let counter = self.send_counter;
        self.send_counter += 1;
        Some(TransportHeader {
            counter,
            kind: gen_type(self.awg_transport),
            remote_index: self.remote_index,
        })
    }

    pub(in crate::outbound) fn reserve_seal(&mut self) -> Option<PreparedSeal> {
        let header = self.reserve_transport()?;
        Some(PreparedSeal {
            cipher: Arc::clone(&self.send_cipher),
            header,
        })
    }

    /// Open a transport message addressed to us; enforces the replay window.
    /// Returns the padded plaintext — trim via the inner IP header.
    pub fn open(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        let mut plain = Vec::new();
        self.open_into(msg, &mut plain).then_some(plain)
    }

    /// Same as [`Self::open`], but decrypts into a caller-provided scratch
    /// buffer so a hot path can recycle instead of allocating per packet.
    /// On success `out` holds the plaintext; on failure its contents are
    /// unspecified (zeroed after a bad tag).
    pub fn open_into(&mut self, msg: &[u8], out: &mut Vec<u8>) -> bool {
        let Some((counter, ciphertext, tag)) = self.transport_parts(msg) else {
            return false;
        };
        out.clear();
        out.extend_from_slice(ciphertext);
        authenticate_transport(&self.recv_cipher, counter, out, tag) && self.accept_counter(counter)
    }

    pub(super) fn transport_parts<'a>(
        &self,
        msg: &'a [u8],
    ) -> Option<(u64, &'a [u8], &'a [u8; 16])> {
        if msg.len() < TRANSPORT_HEADER_LEN + 16 {
            return None;
        }
        let word = type_word(msg)?;
        let (lo, hi) = self.awg_transport;
        if word < lo || word > hi {
            return None;
        }
        let receiver = u32::from_le_bytes(msg[4..8].try_into().unwrap());
        if receiver != self.local_index {
            return None;
        }
        let counter = u64::from_le_bytes(msg[8..16].try_into().unwrap());
        if counter > REJECT_AFTER_MESSAGES {
            return None;
        }
        let body = &msg[TRANSPORT_HEADER_LEN..];
        let (ciphertext, tag) = body.split_at(body.len() - 16);
        let tag: &[u8; 16] = tag.try_into().expect("16-byte tag");
        Some((counter, ciphertext, tag))
    }

    pub(super) fn accept_counter(&mut self, counter: u64) -> bool {
        if !self.recv_any {
            self.recv_any = true;
            self.recv_max = counter;
            self.recv_bitmap[0] |= 1;
            return true;
        }
        if counter > self.recv_max {
            let diff = counter - self.recv_max;
            if diff >= RECV_WINDOW {
                self.recv_bitmap = [0; 32];
            } else {
                self.shift_older(diff as u32);
            }
            self.recv_max = counter;
            self.recv_bitmap[0] |= 1;
            return true;
        }
        let i = self.recv_max - counter;
        if i >= RECV_WINDOW {
            return false;
        }
        let bit = i as usize;
        let word = self.recv_bitmap[bit / 64];
        if word & (1u64 << (bit % 64)) != 0 {
            return false;
        }
        self.recv_bitmap[bit / 64] |= 1u64 << (bit % 64);
        true
    }

    /// Move existing bits to higher positions (they become "older").
    /// `new[i] = old[i - diff]` over the 2048-bit window.
    fn shift_older(&mut self, diff: u32) {
        let words = (diff / 64) as usize;
        let bits = diff % 64;
        let mut new = [0u64; 32];
        for (w, out) in new.iter_mut().enumerate() {
            let src = w as isize - words as isize;
            if src < 0 {
                continue;
            }
            let src = src as usize;
            let mut v = self.recv_bitmap[src] << bits;
            if bits > 0 && src > 0 {
                v |= self.recv_bitmap[src - 1] >> (64 - bits);
            }
            *out = v;
        }
        self.recv_bitmap = new;
    }
}

pub(super) fn authenticate_transport(
    cipher: &ChaChaPoly,
    counter: u64,
    plaintext: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher.open(&nonce, &[], plaintext, tag)
}

/// Decrypt a cookie reply; returns the mac2 key cookie.
pub fn decrypt_cookie(
    msg: &[u8],
    peer_static_pub: &[u8; 32],
    last_mac1: &[u8; 16],
    expect_receiver: u32,
) -> Result<[u8; 16], &'static str> {
    if msg.len() != COOKIE_REPLY_LEN {
        return Err("short cookie reply");
    }
    // The magic-header word was range-validated by the caller's demux.
    let receiver = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    if receiver != expect_receiver {
        return Err("cookie reply receiver index mismatch");
    }
    let mut key_in = Vec::with_capacity(LABEL_COOKIE.len() + 32);
    key_in.extend_from_slice(LABEL_COOKIE);
    key_in.extend_from_slice(peer_static_pub);
    let key = hash(&key_in);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&msg[8..32]),
            Payload {
                msg: &msg[32..64],
                aad: last_mac1,
            },
        )
        .map_err(|_| "cookie decrypt failed")?;
    if plain.len() != 16 {
        return Err("bad cookie length");
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Trim transport padding using the inner IPv4/IPv6 total length.
pub fn trim_ip_padding(padded: &[u8]) -> &[u8] {
    if padded.len() < 20 {
        return padded;
    }
    match padded[0] >> 4 {
        4 => {
            let total = u16::from_be_bytes([padded[2], padded[3]]) as usize;
            if total >= 20 && total <= padded.len() {
                &padded[..total]
            } else {
                padded
            }
        }
        6 => {
            if padded.len() < 40 {
                return padded;
            }
            let payload = u16::from_be_bytes([padded[4], padded[5]]) as usize;
            let total = 40 + payload;
            if total <= padded.len() {
                &padded[..total]
            } else {
                padded
            }
        }
        _ => padded,
    }
}

/// Classify a received WireGuard message; `None` for unknown types.
/// The classification is by the leading magic-header word; plain WireGuard
/// keeps types 1–4.
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "forkop-client-lite"))]
    #[test]
    fn tailscale_hybrid_handshake_authenticates_wire_fields_and_transport() {
        let initiator_private = [11; 32];
        let responder_private = [22; 32];
        let initiator_public = PublicKey::from(&StaticSecret::from(initiator_private)).to_bytes();
        let responder_public = PublicKey::from(&StaticSecret::from(responder_private)).to_bytes();
        let timestamp = tai64n_now();
        let mut initiator = build_tailscale_initiation(
            &initiator_private,
            &initiator_public,
            &responder_public,
            None,
            &timestamp,
            true,
            true,
        )
        .unwrap();
        assert_eq!(initiator.initiation().len(), 1348);
        assert_eq!(
            type_word(initiator.initiation()),
            Some(1 | TAILSCALE_RETRY_BIT)
        );
        assert_eq!(tailscale_type_word(initiator.initiation()), Some(1));
        let cookie = [77; 16];
        initiator.set_cookie(&cookie);
        let packet = initiator.initiation();
        assert_eq!(
            initiator.mac1(),
            mac(&mac1_key(&responder_public), &packet[..1316])
        );
        assert_eq!(packet[1332..], mac(&cookie, &packet[..1332]));

        let received =
            process_tailscale_initiation(&responder_private, &responder_public, packet).unwrap();
        assert!(received.is_hybrid());
        assert_eq!(received.timestamp, timestamp);
        assert_eq!(received.sender_static_pub, initiator_public);
        assert!(process_initiation(&responder_private, &responder_public, packet).is_err());
        let mut corrupted = packet.to_vec();
        corrupted[40] ^= 1;
        // A public-key MAC1 is cheap to recompute. Transcript AEAD must still reject this.
        let repaired_mac = mac(&mac1_key(&responder_public), &corrupted[..1316]);
        corrupted[1316..1332].copy_from_slice(&repaired_mac);
        assert!(
            process_tailscale_initiation(&responder_private, &responder_public, &corrupted)
                .is_err()
        );

        let (response, mut responder_session) =
            build_response(&received, &responder_private, None, 2 | TAILSCALE_RETRY_BIT);
        assert_eq!(response.len(), 1196);
        assert_eq!(tailscale_type_word(&response), Some(2));
        assert!(
            process_response(
                &initiator,
                &response[..RESPONSE_LEN],
                &initiator_public,
                None
            )
            .is_err()
        );
        let mut corrupted = response.clone();
        corrupted[44] ^= 1;
        let repaired_mac = mac(&mac1_key(&initiator_public), &corrupted[..1164]);
        corrupted[1164..1180].copy_from_slice(&repaired_mac);
        assert!(process_response(&initiator, &corrupted, &initiator_public, None).is_err());

        let mut initiator_session =
            process_response(&initiator, &response, &initiator_public, None).unwrap();
        let packet = initiator_session.seal(b"one").unwrap();
        assert_eq!(&responder_session.open(&packet).unwrap()[..3], b"one");
        let packet = responder_session.seal(b"two").unwrap();
        assert_eq!(&initiator_session.open(&packet).unwrap()[..3], b"two");
    }

    #[test]
    fn initiation_layout() {
        let priv_a = [7u8; 32];
        let pub_a = PublicKey::from(&StaticSecret::from(priv_a));
        let priv_b = [9u8; 32];
        let pub_b = PublicKey::from(&StaticSecret::from(priv_b));
        let hs = build_initiation(
            &priv_a,
            pub_a.as_bytes(),
            pub_b.as_bytes(),
            None,
            &tai64n_now(),
            MSG_INITIATION as u32,
        );
        let msg = hs.initiation().to_vec();
        assert_eq!(msg.len(), INITIATION_LEN);
        assert_eq!(msg[0], MSG_INITIATION);
        assert_eq!(&msg[1..4], &[0, 0, 0]);
        assert_ne!(&msg[4..8], &[0, 0, 0, 0]);
        // mac1 present (non-zero), mac2 zeros without a cookie.
        assert_ne!(&msg[116..132], &[0u8; 16][..]);
        assert_eq!(&msg[132..148], &[0u8; 16][..]);

        // With a cookie the mac2 field changes; mac1 stays stable.
        let mut with_cookie = build_initiation(
            &priv_a,
            pub_a.as_bytes(),
            pub_b.as_bytes(),
            None,
            &tai64n_now(),
            1,
        );
        // Same inputs → rebuild produces different ephemeral; instead patch.
        let cookie = [3u8; 16];
        with_cookie.set_cookie(&cookie);
        assert_ne!(&with_cookie.initiation()[132..148], &[0u8; 16][..]);
    }

    #[test]
    fn transport_roundtrip() {
        let mut a = Session {
            local_index: 1,
            remote_index: 2,
            send_cipher: Arc::new(ChaChaPoly::new(&[1u8; 32])),
            recv_cipher: Arc::new(ChaChaPoly::new(&[2u8; 32])),
            send_counter: 0,
            recv_max: 0,
            recv_any: false,
            recv_bitmap: [0; 32],
            awg_transport: HDR_TRANSPORT,
        };
        let mut b = Session {
            local_index: 2,
            remote_index: 1,
            send_cipher: Arc::new(ChaChaPoly::new(&[2u8; 32])),
            recv_cipher: Arc::new(ChaChaPoly::new(&[1u8; 32])),
            send_counter: 0,
            recv_max: 0,
            recv_any: false,
            recv_bitmap: [0; 32],
            awg_transport: HDR_TRANSPORT,
        };
        let pkt = b"hello wireguard tunnel packet";
        let msg = a.seal(pkt).expect("seal");
        assert_eq!(msg[0], MSG_TRANSPORT);
        assert_eq!(&msg[4..8], &2u32.to_le_bytes());
        let out = b.open(&msg).expect("open");
        assert_eq!(&out[..pkt.len()], pkt);
        assert!(out[pkt.len()..].iter().all(|b| *b == 0));
        assert_eq!(out.len() % 16, 0);
        // replay rejected
        assert!(b.open(&msg).is_none());
        // wrong receiver index rejected
        let mut other = msg.clone();
        other[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(b.open(&other).is_none());
    }

    #[test]
    fn reserved_transport_uses_its_original_epoch_and_counter() {
        let mut sender = test_session(1, 2, [1; 32], [2; 32]);
        let mut peer = test_session(2, 1, [2; 32], [1; 32]);
        sender.send_counter = REJECT_AFTER_MESSAGES;
        let work = sender.reserve_seal().unwrap();
        assert!(sender.reserve_seal().is_none());
        drop(sender);
        let mut wire = Vec::new();
        work.seal(b"old", 16, 0, &mut wire);
        assert_eq!(&wire[8..16], &REJECT_AFTER_MESSAGES.to_le_bytes());
        assert_eq!(&peer.open(&wire).unwrap()[..3], b"old");
        assert!(peer.open(&wire).is_none());
        let mut other = test_session(2, 1, [2; 32], [7; 32]);
        assert!(other.open(&wire).is_none());
    }

    fn test_session(local: u32, remote: u32, send: [u8; 32], recv: [u8; 32]) -> Session {
        Session {
            local_index: local,
            remote_index: remote,
            send_cipher: Arc::new(ChaChaPoly::new(&send)),
            recv_cipher: Arc::new(ChaChaPoly::new(&recv)),
            send_counter: 0,
            recv_max: 0,
            recv_any: false,
            recv_bitmap: [0; 32],
            awg_transport: HDR_TRANSPORT,
        }
    }

    fn counter_nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        nonce
    }

    /// Transport messages match a plain RustCrypto ChaCha20-Poly1305
    /// construction byte for byte, in both directions.
    #[test]
    fn transport_matches_reference_aead() {
        use chacha20poly1305::aead::AeadInPlace;

        let send_key = [0x5au8; 32];
        let recv_key = [0xa7u8; 32];
        let reference_tx = ChaCha20Poly1305::new(Key::from_slice(&send_key));
        let reference_rx = ChaCha20Poly1305::new(Key::from_slice(&recv_key));
        let mut s = test_session(7, 9, send_key, recv_key);

        for (counter, len) in [0usize, 1, 15, 16, 17, 255, 256, 257, 1420, 1500]
            .into_iter()
            .enumerate()
        {
            let counter = counter as u64;
            let pkt: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();

            // Ours -> reference.
            let msg = s.seal(&pkt).expect("seal");
            let padded = len + (16 - len % 16) % 16;
            let mut want = Vec::new();
            want.extend_from_slice(&u32::from(MSG_TRANSPORT).to_le_bytes());
            want.extend_from_slice(&9u32.to_le_bytes());
            want.extend_from_slice(&counter.to_le_bytes());
            want.extend_from_slice(&pkt);
            want.resize(TRANSPORT_HEADER_LEN + padded, 0);
            let tag = reference_tx
                .encrypt_in_place_detached(
                    Nonce::from_slice(&counter_nonce(counter)),
                    &[],
                    &mut want[TRANSPORT_HEADER_LEN..],
                )
                .expect("reference seal");
            want.extend_from_slice(&tag);
            assert_eq!(msg, want, "sealed bytes, len {len}");

            // Reference -> ours.
            let mut body = pkt.clone();
            body.resize(padded, 0);
            let tag = reference_rx
                .encrypt_in_place_detached(
                    Nonce::from_slice(&counter_nonce(counter)),
                    &[],
                    &mut body,
                )
                .expect("reference seal");
            let mut msg = Vec::new();
            msg.extend_from_slice(&u32::from(MSG_TRANSPORT).to_le_bytes());
            msg.extend_from_slice(&7u32.to_le_bytes());
            msg.extend_from_slice(&counter.to_le_bytes());
            msg.extend_from_slice(&body);
            msg.extend_from_slice(&tag);
            let out = s.open(&msg).expect("open reference message");
            assert_eq!(&out[..len], &pkt[..], "opened bytes, len {len}");
            assert!(out[len..].iter().all(|b| *b == 0));
        }
    }

    /// A bad tag is refused and leaves the replay window alone, so the
    /// genuine packet with the same counter still gets in.
    #[test]
    fn bad_tag_does_not_move_replay_window() {
        let mut a = test_session(1, 2, [1u8; 32], [2u8; 32]);
        let mut b = test_session(2, 1, [2u8; 32], [1u8; 32]);
        for len in [0usize, 64, 300, 1400] {
            let pkt = vec![0x42u8; len];
            let msg = a.seal(&pkt).expect("seal");

            let mut bad_tag = msg.clone();
            let last = bad_tag.len() - 1;
            bad_tag[last] ^= 1;
            assert!(b.open(&bad_tag).is_none(), "bad tag, len {len}");

            let mut bad_body = msg.clone();
            bad_body[TRANSPORT_HEADER_LEN] ^= 0x80;
            assert!(b.open(&bad_body).is_none(), "bad body, len {len}");

            let out = b.open(&msg).expect("genuine packet after forgeries");
            assert_eq!(&out[..len], &pkt[..]);
            assert!(b.open(&msg).is_none(), "replay, len {len}");
        }
    }

    #[test]
    fn recv_window_out_of_order() {
        let mut s = Session {
            local_index: 1,
            remote_index: 2,
            send_cipher: Arc::new(ChaChaPoly::new(&[0u8; 32])),
            recv_cipher: Arc::new(ChaChaPoly::new(&[0u8; 32])),
            send_counter: 0,
            recv_max: 0,
            recv_any: false,
            recv_bitmap: [0; 32],
            awg_transport: HDR_TRANSPORT,
        };
        assert!(s.accept_counter(5));
        assert!(s.accept_counter(3));
        assert!(s.accept_counter(9));
        assert!(!s.accept_counter(5));
        assert!(!s.accept_counter(3));
        assert!(s.accept_counter(4));
        assert!(s.accept_counter(100));
        assert!(s.accept_counter(6));
        assert!(!s.accept_counter(6));
        // far jump clears the window
        assert!(s.accept_counter(5000));
        assert!(!s.accept_counter(5000));
        // edge of the 2048-counter window: i < 2048 accepted, i >= 2048 not
        assert!(s.accept_counter(5000 - 2047));
        assert!(!s.accept_counter(5000 - 2048));
    }

    #[test]
    fn trim_padding_ip4() {
        let mut pkt = vec![0x45u8, 0];
        pkt.extend_from_slice(&24u16.to_be_bytes()); // total length 24
        pkt.resize(32, 0); // padded to 32
        assert_eq!(trim_ip_padding(&pkt).len(), 24);
    }

    /// Mirror of wireguard-go's ConsumeMessageInitiation + CreateMessageResponse,
    /// used to check `process_response` against the reference construction.
    #[test]
    fn response_from_wireguard_go_mirror() {
        let priv_a = [0x11u8; 32]; // initiator (us)
        let priv_b = [0x22u8; 32]; // responder (reference)
        let pub_a = PublicKey::from(&StaticSecret::from(priv_a));
        let pub_b = PublicKey::from(&StaticSecret::from(priv_b));
        let hs = build_initiation(
            &priv_a,
            pub_a.as_bytes(),
            pub_b.as_bytes(),
            None,
            &tai64n_now(),
            1,
        );
        let msg = hs.initiation().to_vec();

        // --- ConsumeMessageInitiation (responder side, from wireguard-go) ---
        let ck0 = hash(CONSTRUCTION);
        let mut h = hash_concat(&hash_concat(&ck0, IDENTIFIER), pub_b.as_bytes());
        h = hash_concat(&h, &msg[8..40]); // mixHash(initiator ephemeral)
        let mut ck = mix_key(&ck0, &msg[8..40]).1;

        // decrypt static: KDF2(ck, ss = DH(priv_b, e_i))
        let (prk, ck1) = mix_key(
            &ck,
            &dh(&priv_b, &<[u8; 32]>::try_from(&msg[8..40]).unwrap()),
        );
        let key = key2(&prk, &ck1);
        ck = ck1;
        let enc_static = &msg[40..88];
        let plain_static = aead_open(&key, 0, enc_static, &h).expect("consume: static decrypt");
        assert_eq!(plain_static, pub_a.as_bytes());
        h = hash_concat(&h, enc_static);

        // decrypt timestamp: KDF2(ck, precomputedStaticStatic = DH(priv_b, pub_a))
        let (prk, ck2) = mix_key(&ck, &dh(&priv_b, pub_a.as_bytes()));
        let key = key2(&prk, &ck2);
        ck = ck2;
        let enc_ts = &msg[88..116];
        let plain_ts = aead_open(&key, 0, enc_ts, &h).expect("consume: timestamp decrypt");
        assert_eq!(plain_ts.len(), 12);
        h = hash_concat(&h, enc_ts);

        // mac1 check: keyed by the responder's own static public.
        let m1 = mac(&mac1_key(pub_b.as_bytes()), &msg[..116]);
        assert_eq!(msg[116..132], m1);

        // --- CreateMessageResponse (responder side) with a forced ephemeral ---
        let sender_index = 0xDEAD_BEEFu32;
        let e_r_priv = [0x33u8; 32];
        let e_r_pub = PublicKey::from(&StaticSecret::from(e_r_priv));
        h = hash_concat(&h, e_r_pub.as_bytes());
        ck = mix_key(&ck, e_r_pub.as_bytes()).1;
        // ee = DH(e_r, e_i)
        ck = mix_key(
            &ck,
            &dh(&e_r_priv, &<[u8; 32]>::try_from(&msg[8..40]).unwrap()),
        )
        .1;
        // se = DH(e_r, static_a)
        ck = mix_key(&ck, &dh(&e_r_priv, pub_a.as_bytes())).1;
        // KDF3 psk step
        let zero_psk = [0u8; 32];
        let (prk, ck4) = mix_key(&ck, &zero_psk);
        let tau = key2(&prk, &ck4);
        let mut m3 = [0u8; 33];
        m3[..32].copy_from_slice(&tau);
        m3[32] = 0x03;
        let key = hmac(&prk, &m3);
        h = hash_concat(&h, &tau);
        let empty_ct = aead_seal(&key, 0, &[], &h);
        assert_eq!(empty_ct.len(), 16);

        let mut resp = Vec::with_capacity(RESPONSE_LEN);
        resp.push(MSG_RESPONSE);
        resp.extend_from_slice(&[0, 0, 0]);
        resp.extend_from_slice(&sender_index.to_le_bytes());
        resp.extend_from_slice(&hs.sender_index.to_le_bytes());
        resp.extend_from_slice(e_r_pub.as_bytes());
        resp.extend_from_slice(&empty_ct);
        let m1 = mac(&mac1_key(pub_a.as_bytes()), &resp[..60]);
        resp.extend_from_slice(&m1);
        resp.extend_from_slice(&[0u8; 16]);
        assert_eq!(resp.len(), RESPONSE_LEN);

        let session = process_response(&hs, &resp, pub_a.as_bytes(), None)
            .expect("process_response against wireguard-go mirror");
        assert_eq!(session.remote_index, sender_index);

        // With a psk: consume state is unaffected (psk enters only the
        // response KDF3 step), so rebuild the response from the same h/ck.
        let hs2 = build_initiation(
            &priv_a,
            pub_a.as_bytes(),
            pub_b.as_bytes(),
            None,
            &tai64n_now(),
            1,
        );
        let msg2 = hs2.initiation().to_vec();
        let mut h = hash_concat(&hash_concat(&ck0, IDENTIFIER), pub_b.as_bytes());
        h = hash_concat(&h, &msg2[8..40]);
        let mut ck = mix_key(&ck0, &msg2[8..40]).1;
        let (prk, ck1) = mix_key(
            &ck,
            &dh(&priv_b, &<[u8; 32]>::try_from(&msg2[8..40]).unwrap()),
        );
        let key = key2(&prk, &ck1);
        ck = ck1;
        let enc_static = &msg2[40..88];
        assert!(aead_open(&key, 0, enc_static, &h).is_some());
        h = hash_concat(&h, enc_static);
        let (prk, ck2) = mix_key(&ck, &dh(&priv_b, pub_a.as_bytes()));
        let key = key2(&prk, &ck2);
        ck = ck2;
        let enc_ts = &msg2[88..116];
        let plain_ts = aead_open(&key, 0, enc_ts, &h).expect("psk path: timestamp decrypt");
        assert_eq!(plain_ts.len(), 12);
        h = hash_concat(&h, enc_ts);

        let sender_index = 0xBEEF_0001u32;
        let psk = [7u8; 32];
        let e_r_priv = [0x44u8; 32];
        let e_r_pub = PublicKey::from(&StaticSecret::from(e_r_priv));
        h = hash_concat(&h, e_r_pub.as_bytes());
        ck = mix_key(&ck, e_r_pub.as_bytes()).1;
        ck = mix_key(
            &ck,
            &dh(&e_r_priv, &<[u8; 32]>::try_from(&msg2[8..40]).unwrap()),
        )
        .1;
        ck = mix_key(&ck, &dh(&e_r_priv, pub_a.as_bytes())).1;
        let (prk, ck4) = mix_key(&ck, &psk);
        let tau = key2(&prk, &ck4);
        let mut m3 = [0u8; 33];
        m3[..32].copy_from_slice(&tau);
        m3[32] = 0x03;
        let key = hmac(&prk, &m3);
        h = hash_concat(&h, &tau);
        let empty_ct = aead_seal(&key, 0, &[], &h);

        let mut resp = Vec::with_capacity(RESPONSE_LEN);
        resp.push(MSG_RESPONSE);
        resp.extend_from_slice(&[0, 0, 0]);
        resp.extend_from_slice(&sender_index.to_le_bytes());
        resp.extend_from_slice(&hs2.sender_index.to_le_bytes());
        resp.extend_from_slice(e_r_pub.as_bytes());
        resp.extend_from_slice(&empty_ct);
        let m1 = mac(&mac1_key(pub_a.as_bytes()), &resp[..60]);
        resp.extend_from_slice(&m1);
        resp.extend_from_slice(&[0u8; 16]);

        let session = process_response(&hs2, &resp, pub_a.as_bytes(), Some(&psk))
            .expect("process_response with psk");
        assert_eq!(session.remote_index, sender_index);
    }

    /// Response captured from the reference binary: state, mac1, mirror
    /// derivation and `process_response` must all agree with wireguard-go.
    #[test]
    fn reference_response_vector() {
        fn dec(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        let init = dec(
            "01000000166a1eda0be52a1eb11f52cf8ba370b7a8b0cbe5207841b98d7b06d484a3944b91883b6d03ead7aad26305af2ac564c19cb75d75cb95ecf1ef5bc4e5b4fd9c1eb79789238b015eb4be2f8927917755537291e39471d4b094aaaa876bc8b40f7372205e0411573445f19e769e343568c7840957e02b641b028a9bcf7e8e9884fb00000000000000000000000000000000",
        );
        let msg = dec(
            "02000000fae8310a166a1edac4413ee0d4c755c340025ad2bcdf21bb63b22989c5c87535bb48e45f64d58a16f15b50603cc874edbbfbfab3833ec65e9730c5777ed056cab8520d9d0c6f9a5700000000000000000000000000000000",
        );
        let dumped_h = dec("47c25c9cf6e89642431a351bac4a4dcbcbc025ca15941cb86fb778090e1a5ef4");
        let dumped_ck = dec("b1ba1729443f2000825f5d9898a85cb9915ed83973b27455c61c7ba247f1a70b");
        let dumped_epriv = dec("f101e5a2570dd9e6da66eeb3db57b3ccf92ba6e7aed39822b6eaca669de38295");
        let sender_index = 3659426326u32;
        let priv_a = [0x11u8; 32];
        let priv_b = [0x22u8; 32];
        let pub_a = PublicKey::from(&StaticSecret::from(priv_a));
        let pub_b = PublicKey::from(&StaticSecret::from(priv_b));
        let mut h32 = [0u8; 32];
        h32.copy_from_slice(&dumped_h);
        let mut ck32 = [0u8; 32];
        ck32.copy_from_slice(&dumped_ck);
        let mut ep32 = [0u8; 32];
        ep32.copy_from_slice(&dumped_epriv);

        // 1) mac1 of the captured response must key off our public key.
        let m1 = mac(&mac1_key(pub_a.as_bytes()), &msg[..60]);
        assert_eq!(msg[60..76], m1, "mac1 mismatch");

        // 2) mirror-consume the captured initiation and compare with the
        //    runtime handshake state.
        let ck0 = hash(CONSTRUCTION);
        let mut h = hash_concat(&hash_concat(&ck0, IDENTIFIER), pub_b.as_bytes());
        h = hash_concat(&h, &init[8..40]);
        let mut ck = mix_key(&ck0, &init[8..40]).1;
        let (prk, ck1) = mix_key(
            &ck,
            &dh(&priv_b, &<[u8; 32]>::try_from(&init[8..40]).unwrap()),
        );
        let key = key2(&prk, &ck1);
        ck = ck1;
        let es = aead_open(&key, 0, &init[40..88], &h).expect("consume static");
        assert_eq!(&es[..], pub_a.as_bytes());
        h = hash_concat(&h, &init[40..88]);
        let (prk, ck2) = mix_key(&ck, &dh(&priv_b, pub_a.as_bytes()));
        let key = key2(&prk, &ck2);
        ck = ck2;
        assert!(
            aead_open(&key, 0, &init[88..116], &h).is_some(),
            "consume timestamp"
        );
        h = hash_concat(&h, &init[88..116]);
        assert_eq!(h, h32, "mirror-consume hash != runtime hs.h");
        assert_eq!(ck, ck32, "mirror-consume chain != runtime hs.ck");

        // 3) mirror-create the response with the responder's captured
        //    ephemeral, computing both DHs from the initiator side
        //    (DH is symmetric: ee = DH(e_i, e_r), se = DH(s_i, e_r)).
        let mut e_r = [0u8; 32];
        e_r.copy_from_slice(&msg[12..44]);
        h = hash_concat(&h, &e_r);
        ck = mix_key(&ck, &e_r).1;
        ck = mix_key(&ck, &dh(&ep32, &e_r)).1; // ee
        ck = mix_key(&ck, &dh(&priv_a, &e_r)).1; // se
        let zero_psk = [0u8; 32];
        let (prk, ck4) = mix_key(&ck, &zero_psk);
        let tau = key2(&prk, &ck4);
        let mut m3 = [0u8; 33];
        m3[..32].copy_from_slice(&tau);
        m3[32] = 0x03;
        let key = hmac(&prk, &m3);
        h = hash_concat(&h, &tau);
        let expect_enc = aead_seal(&key, 0, &[], &h);

        // 4) replay the captured message through process_response.
        let hs2 = Handshake {
            ck: ck32,
            h: h32,
            e_priv: ep32,
            our_static_priv: priv_a,
            kem_private: None,
            sender_index,
            initiation: init.clone(),
        };
        let session = process_response(&hs2, &msg, pub_a.as_bytes(), None)
            .expect("process_response against reference capture");
        assert_eq!(
            session.remote_index,
            u32::from_le_bytes(msg[4..8].try_into().unwrap()),
            "remote index"
        );

        // 5) mirror derivation must reproduce the reference's encrypted field
        //    byte for byte — validates KDF3 against the reference binary.
        assert_eq!(
            expect_enc.as_slice(),
            &msg[44..60],
            "mirror-created response differs from reference"
        );
    }

    #[test]
    fn test_responder_handshake_roundtrip() {
        let priv_init = [0x33u8; 32];
        let priv_resp = [0x44u8; 32];
        let pub_init = *PublicKey::from(&StaticSecret::from(priv_init)).as_bytes();
        let pub_resp = *PublicKey::from(&StaticSecret::from(priv_resp)).as_bytes();

        let hs = build_initiation(
            &priv_init,
            &pub_init,
            &pub_resp,
            None,
            &tai64n_now(),
            HDR_INIT.0,
        );

        // Responder consumes initiation
        let init_res =
            process_initiation(&priv_resp, &pub_resp, hs.initiation()).expect("process_initiation");
        assert_eq!(init_res.sender_static_pub, pub_init);
        assert_eq!(init_res.sender_index, hs.sender_index);

        // Responder builds response
        let (resp_msg, mut resp_session) =
            build_response(&init_res, &priv_resp, None, HDR_RESPONSE.0);

        // Initiator consumes response
        let mut init_session =
            process_response(&hs, &resp_msg, &pub_init, None).expect("process_response");

        assert_eq!(init_session.remote_index, resp_session.local_index);
        assert_eq!(resp_session.remote_index, init_session.local_index);

        // Transport: initiator -> responder
        let plain_msg = b"hello from wireguard client";
        let sealed_by_init = init_session.seal(plain_msg).expect("init seal");
        // Unauthenticated high counters must not poison the replay window.
        let mut forged = sealed_by_init.clone();
        forged[8..16].copy_from_slice(&1_000_000u64.to_le_bytes());
        assert!(resp_session.open(&forged).is_none());
        let opened_by_resp = resp_session.open(&sealed_by_init).expect("resp open");
        assert_eq!(&opened_by_resp[..plain_msg.len()], plain_msg);
        assert!(resp_session.open(&sealed_by_init).is_none());

        // Transport: responder -> initiator
        let reply_msg = b"hello from wireguard server";
        let sealed_by_resp = resp_session.seal(reply_msg).expect("resp seal");
        let opened_by_init = init_session.open(&sealed_by_resp).expect("init open");
        assert_eq!(&opened_by_init[..reply_msg.len()], reply_msg);
    }
}

#[cfg(test)]
mod mtu_padding_wire_tests {
    use super::super::awg;
    use super::*;
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20poly1305::aead::AeadInPlace;

    #[test]
    fn mtu_wire_boundaries_reference_aead_and_tamper() {
        let key = [0x5a; 32];
        let reference = ChaCha20Poly1305::new(Key::from_slice(&key));
        for (prefix, protected, word) in [
            (0, false, 4u32),
            (16, false, 0x12345678),
            (16, true, 0x12345678),
        ] {
            for (len, expected_padding) in [
                (0, 0),
                (15, 1),
                (16, 0),
                (17, 15),
                (1376, 0),
                (1380, 0),
                (1381, 15),
                (1392, 4),
                (2760, 0),
                (2761, 15),
            ] {
                let mut sender = Session {
                    local_index: 7,
                    remote_index: 9,
                    send_cipher: Arc::new(ChaChaPoly::new(&key)),
                    recv_cipher: Arc::new(ChaChaPoly::new(&[0x33; 32])),
                    send_counter: 0,
                    recv_max: 0,
                    recv_any: false,
                    recv_bitmap: [0; 32],
                    awg_transport: (word, word),
                };
                let payload: Vec<u8> = (0..len).map(|n| (n % 251) as u8).collect();
                let pad = if prefix == 0 {
                    awg::normal_transport_padding(len, 1380)
                } else {
                    let params = awg::AwgParams::from_obj(
                        serde_json::json!({"s4":16}).as_object().unwrap(),
                        "test",
                    )
                    .unwrap()
                    .unwrap();
                    awg::transport_padding(&params, 5000, len, prefix, 1380)
                };
                assert_eq!(pad, expected_padding);
                let mut wire = Vec::new();
                assert!(sender.seal_into(&payload, len + pad, prefix, &mut wire));
                assert_eq!(wire.len(), prefix + 32 + len + expected_padding);
                wire[..prefix].fill(0xa5);
                if protected {
                    let (nonce, body) = wire.split_at_mut(prefix);
                    assert!(awg::mask_header(&[0x77; 32], nonce, &mut body[..16]));
                    // Independent reference primitive unmasks the protected header.
                    chacha20::ChaCha20::new((&[0x77; 32]).into(), (&[0xa5; 12]).into())
                        .apply_keystream(&mut body[..16]);
                }
                assert!(wire[..prefix].iter().all(|b| *b == 0xa5));
                assert_eq!(&wire[prefix..prefix + 4], &word.to_le_bytes());
                assert_eq!(&wire[prefix + 4..prefix + 8], &9u32.to_le_bytes());
                assert_eq!(&wire[prefix + 8..prefix + 16], &0u64.to_le_bytes());
                let encrypted = &wire[prefix + 16..];
                let decode = |bytes: &[u8]| {
                    let (ciphertext, tag) = bytes.split_at(bytes.len() - 16);
                    let mut plaintext = ciphertext.to_vec();
                    reference
                        .decrypt_in_place_detached(
                            Nonce::from_slice(&[0; 12]),
                            b"",
                            &mut plaintext,
                            tag.into(),
                        )
                        .map(|()| plaintext)
                };
                let decoded = decode(encrypted).expect("independent RustCrypto AEAD");
                assert_eq!(&decoded[..len], &payload);
                assert!(decoded[len..].iter().all(|b| *b == 0));
                assert_eq!(decoded.len(), len + expected_padding);
                let mut bad_tag = encrypted.to_vec();
                *bad_tag.last_mut().unwrap() ^= 1;
                assert!(decode(&bad_tag).is_err());
                if len > 0 {
                    let mut bad_content = encrypted.to_vec();
                    bad_content[0] ^= 1;
                    assert!(decode(&bad_content).is_err());
                }
            }
        }
    }
}

#[cfg(all(test, not(feature = "forkop-client-lite")))]
mod tailscale_go_wire_reference {
    use super::*;

    struct FixtureRng<'a>(&'a [u8]);

    impl rand_core::RngCore for FixtureRng<'_> {
        fn next_u32(&mut self) -> u32 {
            rand_core::impls::next_u32_via_fill(self)
        }

        fn next_u64(&mut self) -> u64 {
            rand_core::impls::next_u64_via_fill(self)
        }

        fn fill_bytes(&mut self, out: &mut [u8]) {
            let (prefix, rest) = self.0.split_at(out.len());
            out.copy_from_slice(prefix);
            self.0 = rest;
        }

        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(out);
            Ok(())
        }
    }

    impl rand_core::CryptoRng for FixtureRng<'_> {}

    #[test]
    fn tailscale_go_reference_transcript_and_transport() {
        // The pinned Go device created and consumed both handshake messages,
        // then sealed a transport packet with the responder's session key.
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/tailscale_hybrid_reference.json"
        ))
        .unwrap();
        let bytes = |field: &str| {
            let encoded = fixture[field].as_str().unwrap();
            (0..encoded.len())
                .step_by(2)
                .map(|offset| u8::from_str_radix(&encoded[offset..offset + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let responder_private: [u8; 32] = bytes("responder_private").try_into().unwrap();
        let initiator_private: [u8; 32] = bytes("initiator_private").try_into().unwrap();
        let responder_public = PublicKey::from(&StaticSecret::from(responder_private)).to_bytes();
        let initiator_public = PublicKey::from(&StaticSecret::from(initiator_private)).to_bytes();
        let initiation_packet = bytes("initiation");
        let init =
            process_tailscale_initiation(&responder_private, &responder_public, &initiation_packet)
                .unwrap();
        assert!(init.is_hybrid());
        assert_eq!(init.sender_static_pub, initiator_public);
        assert_eq!(init.ck.as_slice(), bytes("initiation_chain"));
        assert_eq!(init.h.as_slice(), bytes("initiation_hash"));

        let seed = bytes("kem_seed");
        let mut rng = FixtureRng(&seed);
        let (kem_private, kem_public) = MlKem768::generate(&mut rng);
        assert!(rng.0.is_empty());
        assert_eq!(init.kem_public.unwrap().as_bytes(), kem_public.as_bytes());
        let handshake = Handshake {
            ck: init.ck,
            h: init.h,
            e_priv: bytes("initiator_ephemeral").try_into().unwrap(),
            our_static_priv: initiator_private,
            kem_private: Some(Box::new(kem_private)),
            sender_index: init.sender_index,
            initiation: initiation_packet,
        };
        let mut session =
            process_response(&handshake, &bytes("response"), &initiator_public, None).unwrap();
        assert_eq!(
            session.open(&bytes("responder_transport")).unwrap(),
            b"go wire reference"
        );
    }
}
