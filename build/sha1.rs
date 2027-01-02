// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! SHA-1 for git object identities (night-critical-estate, the
//! commit-sig evidence lane). Pure std, no dependency: a registry
//! tarball build has no `git` binary to hash the rebuilt commit
//! object, and the evidence lane must still answer "do these bytes
//! hash to the commit the evidence names?" — git's object id is
//! `sha1("commit " || decimal-length || NUL || object-bytes)`, and
//! this is that hash, nothing more. SHA-1 is not used for security
//! anywhere in this tree; it is used here because it is the identity
//! function git itself defines, and the collision resistance of the
//! digest is not what the evidence lane relies on — the OpenPGP
//! signature over the object is.

pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Lowercase hex of a digest (the shape git prints and the evidence
/// file carries).
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// git's object id for a commit: `sha1("commit " || len || NUL || bytes)`.
pub(crate) fn git_commit_object_id(object: &[u8]) -> String {
    let mut acc = Vec::with_capacity(object.len() + 32);
    acc.extend_from_slice(b"commit ");
    acc.extend_from_slice(object.len().to_string().as_bytes());
    acc.push(0);
    acc.extend_from_slice(object);
    hex(&sha1(&acc))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three classic vectors (NIST FIPS 180-1 appendix): the
    /// implementation is the textbook one or it is nothing.
    #[test]
    fn sha1_matches_the_reference_vectors() {
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            hex(&sha1(&vec![b'a'; 1_000_000])),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    /// The object-id framing is git's: a known commit object (the
    /// empty tree commit shape) hashes to the id git prints for it.
    #[test]
    fn git_commit_object_id_is_gits_framing() {
        let object = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@example.com> 0 +0000\ncommitter A <a@example.com> 0 +0000\n\nempty\n";
        // The id git computes for this exact object, taken from a
        // live `git hash-object -t commit --stdin` on the same bytes.
        assert_eq!(
            git_commit_object_id(object),
            "c7fd544cf8d446de87bc8eddb2c8c5815331899a"
        );
    }
}
