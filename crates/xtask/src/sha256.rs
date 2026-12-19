//! Minimal, dependency-free SHA-256 (FIPS 180-4).
//!
//! Used to produce the release artifact hash so xtask never depends on
//! external Windows utilities (`certutil`) or new hashing crates.
//! Verified against the reference test vectors from the standard.

use std::convert::TryInto;
use std::fmt::Write as _;

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Compute a lowercase hex SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut state = INITIAL_STATE;

    let mut chunks = data.chunks_exact(64);
    for chunk in chunks.by_ref() {
        compress(&mut state, chunk.try_into().expect("chunk is 64 bytes"));
    }
    let tail = chunks.remainder();

    let bit_len = u64::try_from(data.len()).expect("inputs under 2^61 bytes of length");
    let bit_len = bit_len.wrapping_mul(8);

    // Worst case needs two blocks: tail of 56..=63 bytes after 0x80 exceeds 55.
    let mut last = [0_u8; 128];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    let block_count = if tail.len() < 56 { 1 } else { 2 };
    let length_offset = block_count * 64 - 8;
    last[length_offset..length_offset + 8].copy_from_slice(&bit_len.to_be_bytes());

    for chunk in last[..block_count * 64].chunks_exact(64) {
        compress(&mut state, chunk.try_into().expect("chunk is 64 bytes"));
    }

    let mut output = String::with_capacity(64);
    for word in &state {
        let _ = write!(output, "{word:08x}");
    }
    output
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0_u32; 64];
    for (word, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let small_sigma = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let big_sigma = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(small_sigma)
            .wrapping_add(w[i - 7])
            .wrapping_add(big_sigma);
    }

    let mut working = *state;
    for (index, word) in w.iter().enumerate() {
        let sigma1 =
            working[4].rotate_right(6) ^ working[4].rotate_right(11) ^ working[4].rotate_right(25);
        let choose = (working[4] & working[5]) ^ ((!working[4]) & working[6]);
        let temp1 = working[7]
            .wrapping_add(sigma1)
            .wrapping_add(choose)
            .wrapping_add(K[index])
            .wrapping_add(*word);
        let sigma0 =
            working[0].rotate_right(2) ^ working[0].rotate_right(13) ^ working[0].rotate_right(22);
        let majority =
            (working[0] & working[1]) ^ (working[0] & working[2]) ^ (working[1] & working[2]);
        let temp2 = sigma0.wrapping_add(majority);

        working[7] = working[6];
        working[6] = working[5];
        working[5] = working[4];
        working[4] = working[3].wrapping_add(temp1);
        working[3] = working[2];
        working[2] = working[1];
        working[1] = working[0];
        working[0] = temp1.wrapping_add(temp2);
    }
    for (place, amount) in state.iter_mut().zip(working) {
        *place = place.wrapping_add(amount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_vectors_match() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn known_vector_quick_brown_fox() {
        // Public reference sample.
        assert_eq!(
            sha256_hex(b"The quick brown fox jumps over the lazy dog"),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
    }

    #[test]
    fn padding_edges_across_block_boundaries() {
        // 55/56 bytes fall on the single/double block boundary; lengths grew
        // past that catch the split-chunk path and the `chunks_exact`
        // remainder logic.
        let mut previous = String::new();
        for length in [55usize, 56, 63, 64, 65, 127, 128] {
            let data = vec![b'a'; length];
            let hex = sha256_hex(&data);
            assert_eq!(hex.len(), 64);
            assert_ne!(hex, previous, "distinct inputs must hash distinctly");
            previous = hex;
        }
        // 120 * 'a': verified against two independent real implementations
        // (Windows CNG via `Get-FileHash` and `certutil -hashfile`), both of
        // which agree on this digest.
        assert_eq!(
            sha256_hex(&[b'a'; 120]),
            "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"
        );
    }
}
