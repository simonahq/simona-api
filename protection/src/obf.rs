use std::ops::Deref;

/// Compile-time FNV-1a 64-bit hash used to derive unique per-callsite seeds.
pub const fn fnv1a_64(bytes: &[u8], seed: u64) -> u64 {
    let mut h = seed ^ 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

/// SplitMix64 step for generating non-repeating keystream bytes.
#[inline(always)]
pub const fn splitmix64(state: u64) -> u64 {
    let mut z = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[inline(always)]
const fn stream_mask(seed: u64, index: usize) -> (u8, u8, u32) {
    let mix = splitmix64(seed.wrapping_add((index as u64).wrapping_mul(0x517c_c1b7_2722_0a95)));
    let k1 = (mix & 0xff) as u8;
    let k2 = ((mix >> 8) & 0xff) as u8;
    let rot = ((mix >> 16) & 7) as u32;
    (k1, k2, rot)
}

/// Compile-time stream + bit-rotation obfuscation (unique per callsite seed).
pub const fn seal_bytes<const N: usize>(bytes: &[u8], seed: u64) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        let (k1, k2, rot) = stream_mask(seed, i);
        let b = bytes[i].wrapping_add(k1).rotate_left(rot) ^ k2;
        out[i] = b;
        i += 1;
    }
    out
}

/// Runtime decoder paired with `seal_bytes`.
#[inline(never)]
pub fn unseal_string(bytes: &[u8], seed: u64) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    for (i, &enc) in bytes.iter().enumerate() {
        let (k1, k2, rot) = stream_mask(seed, i);
        let b = (enc ^ k2).rotate_right(rot).wrapping_sub(k1);
        out.push(b);
    }
    String::from_utf8(out).unwrap_or_default()
}

/// RAII string wrapper that automatically zeroizes its buffer on drop.
pub struct ObfString(String);

impl ObfString {
    pub fn new(s: String) -> Self {
        Self(s)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for ObfString {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for ObfString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Drop for ObfString {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: valid mutable reference to primitive u8.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub fn zeroize_string(s: &mut String) {
    // SAFETY: writing 0x00 to each byte keeps valid UTF-8 before clearing.
    unsafe {
        zeroize_bytes(s.as_bytes_mut());
    }
    s.clear();
}

#[macro_export]
macro_rules! obf {
    ($s:literal) => {{
        const SRC: &[u8] = $s.as_bytes();
        const LEN: usize = SRC.len();
        const SEED: u64 = $crate::obf::fnv1a_64(
            file!().as_bytes(),
            ((line!() as u64) << 32) ^ ((column!() as u64) << 16) ^ (LEN as u64),
        );
        const ENC: [u8; LEN] = $crate::obf::seal_bytes::<LEN>(SRC, SEED);
        $crate::obf::unseal_string(&ENC, SEED)
    }};
}

/// Like `obf!`, but returns an `ObfString` that zeroizes heap memory on drop.
#[macro_export]
macro_rules! obf_guard {
    ($s:literal) => {{ $crate::obf::ObfString::new($crate::obf!($s)) }};
}
