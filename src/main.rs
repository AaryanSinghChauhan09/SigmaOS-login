// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! sigmaos-login — SigmaOS login/session component.
//!
//! Minimal login(1)-style authenticator: verifies a password against
//! /etc/shadow using pure-Rust crypt(3) implementations (sha512crypt
//! `$6$` and md5crypt `$1$`), then spawns the user's login shell.
//! `--check` mode is scriptable; default mode reads the password from
//! stdin (a termios no-echo layer is a documented next step).

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::{exit, Command, ExitCode};

const VERSION: &str = "sigmaos-login 0.2.0";

const USAGE: &str = "\
sigmaos-login — SigmaOS login/session component

USAGE:
    sigmaos-login <user>              Authenticate and spawn the login shell
    sigmaos-login --check <user>      Verify password from stdin (scriptable)
    sigmaos-login --shell <user>      Print the user's login shell and exit
    sigmaos-login --help | --version

The password is read from stdin. Shadow access requires root (or the
shadow group); without it only accounts with a plaintext password
field in /etc/passwd can authenticate.
";

// ============================ SHA-512 ============================

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

fn rotr(x: u64, n: u32) -> u64 {
    x.rotate_right(n)
}

fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let bitlen = (data.len() as u128) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 128 != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());

    for chunk in msg.as_chunks::<128>().0 {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(chunk[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
            let s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K512[i])
                .wrapping_add(w[i]);
            let s0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ============================== MD5 ==============================

const S_MD5: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const K_MD5: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (mut f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            f = f.wrapping_add(a).wrapping_add(K_MD5[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S_MD5[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

// ========================== crypt(3) ============================

const B64_512: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn b64_group(out: &mut Vec<u8>, b2: u8, b1: u8, b0: u8, n: usize) {
    let mut w = ((b2 as u32) << 16) | ((b1 as u32) << 8) | b0 as u32;
    for _ in 0..n {
        out.push(B64_512[(w & 0x3f) as usize]);
        w >>= 6;
    }
}

/// sha512crypt — `$6$[rounds=N$]salt$hash`
fn sha512_crypt(password: &str, setting: &str) -> Option<String> {
    let mut rounds = 5000u32;
    let mut salt = setting;
    if let Some(rest) = setting.strip_prefix("$6$") {
        salt = rest;
    }
    if let Some(rest) = salt.strip_prefix("rounds=") {
        if let Some((r, s)) = rest.split_once('$') {
            rounds = r.parse().ok()?;
            salt = s;
        }
    }
    let salt: String = salt
        .split('$')
        .next()?
        .chars()
        .filter(|c| c.is_ascii() && !c.is_whitespace())
        .take(16)
        .collect();
    if salt.is_empty() {
        return None;
    }

    let pw = password.as_bytes();
    let pwlen = pw.len();
    let saltb = salt.as_bytes();
    let saltlen = saltb.len();

    // Digest B = sha512(pw + salt + pw)
    let mut b_in = Vec::with_capacity(pwlen * 2 + saltlen);
    b_in.extend_from_slice(pw);
    b_in.extend_from_slice(saltb);
    b_in.extend_from_slice(pw);
    let digest_b = sha512(&b_in);

    // Digest A: pw + salt + B(pwlen bytes) + bits of pwlen
    let mut a_in = Vec::with_capacity(pwlen * 2 + saltlen + pwlen.div_ceil(64) * 64 + 16);
    a_in.extend_from_slice(pw);
    a_in.extend_from_slice(saltb);
    let mut cnt = pwlen;
    while cnt > 0 {
        let take = cnt.min(64);
        a_in.extend_from_slice(&digest_b[..take]);
        cnt -= take;
    }
    let mut i = pwlen;
    while i > 0 {
        if i & 1 == 1 {
            a_in.extend_from_slice(&digest_b);
        } else {
            a_in.extend_from_slice(pw);
        }
        i >>= 1;
    }
    let mut ac = sha512(&a_in);

    // DP = sha512(pw repeated pwlen times); P = first pwlen bytes, cycled.
    let mut dp_in = Vec::with_capacity(pwlen * pwlen);
    for _ in 0..pwlen {
        dp_in.extend_from_slice(pw);
    }
    let dp = sha512(&dp_in);
    let mut p_seq = Vec::with_capacity(pwlen);
    while p_seq.len() < pwlen {
        let take = (pwlen - p_seq.len()).min(64);
        p_seq.extend_from_slice(&dp[..take]);
    }
    p_seq.truncate(pwlen);

    // DS = sha512(salt repeated 16 + ac[0] times); S = first saltlen bytes.
    let reps = 16 + ac[0] as usize;
    let mut ds_in = Vec::with_capacity(saltlen * reps);
    for _ in 0..reps {
        ds_in.extend_from_slice(saltb);
    }
    let ds = sha512(&ds_in);
    let mut s_seq = Vec::with_capacity(saltlen);
    while s_seq.len() < saltlen {
        let take = (saltlen - s_seq.len()).min(64);
        s_seq.extend_from_slice(&ds[..take]);
    }
    s_seq.truncate(saltlen);

    // Rounds 0..rounds-1 per spec step 21.
    for r in 0..rounds {
        let mut c_in = Vec::new();
        if r & 1 == 1 {
            c_in.extend_from_slice(&p_seq);
        } else {
            c_in.extend_from_slice(&ac);
        }
        if r % 3 != 0 {
            c_in.extend_from_slice(&s_seq);
        }
        if r % 7 != 0 {
            c_in.extend_from_slice(&p_seq);
        }
        if r & 1 == 1 {
            c_in.extend_from_slice(&ac);
        } else {
            c_in.extend_from_slice(&p_seq);
        }
        ac = sha512(&c_in);
    }

    // Final permutation: 21 groups of 3 bytes -> 4 chars, then 1 byte -> 2.
    const PERM: [(usize, usize, usize); 21] = [
        (0, 21, 42),
        (22, 43, 1),
        (44, 2, 23),
        (3, 24, 45),
        (25, 46, 4),
        (47, 5, 26),
        (6, 27, 48),
        (28, 49, 7),
        (50, 8, 29),
        (9, 30, 51),
        (31, 52, 10),
        (53, 11, 32),
        (12, 33, 54),
        (34, 55, 13),
        (56, 14, 35),
        (15, 36, 57),
        (37, 58, 16),
        (59, 17, 38),
        (18, 39, 60),
        (40, 61, 19),
        (62, 20, 41),
    ];
    let mut out = Vec::with_capacity(86);
    for &(x, y, z) in &PERM {
        b64_group(&mut out, ac[x], ac[y], ac[z], 4);
    }
    b64_group(&mut out, 0, 0, ac[63], 2);
    Some(format!("$6${salt}${}", String::from_utf8_lossy(&out)))
}

/// md5crypt — `$1$[salt]$hash`
fn md5_crypt(password: &str, setting: &str) -> Option<String> {
    let mut salt = setting;
    if let Some(rest) = setting.strip_prefix("$1$") {
        salt = rest;
    }
    let salt: String = salt
        .split('$')
        .next()?
        .chars()
        .filter(|c| c.is_ascii() && !c.is_whitespace() && *c != '$')
        .take(8)
        .collect();
    if salt.is_empty() {
        return None;
    }
    let pw = password.as_bytes();
    let pwlen = pw.len();
    let saltb = salt.as_bytes();

    // ctx = md5(pw + "$1$" + salt)
    let mut ctx = Vec::with_capacity(pwlen + salt.len() + 3);
    ctx.extend_from_slice(pw);
    ctx.extend_from_slice(b"$1$");
    ctx.extend_from_slice(saltb);

    // alt = md5(pw + salt + pw)
    let mut alt_in = Vec::with_capacity(pwlen * 2 + salt.len());
    alt_in.extend_from_slice(pw);
    alt_in.extend_from_slice(saltb);
    alt_in.extend_from_slice(pw);
    let alt = md5(&alt_in);

    // Mix alt digest into ctx: for cnt=pwlen down, add min(cnt,16) bytes.
    let mut cnt = pwlen;
    while cnt > 0 {
        let take = cnt.min(16);
        ctx.extend_from_slice(&alt[..take]);
        cnt -= take;
    }
    // Then for each bit of pwlen (LSB up): odd bit -> NUL byte,
    // even bit -> first byte of the password (glibc quirk).
    let mut i = pwlen;
    while i > 0 {
        ctx.push(if i & 1 == 1 { 0 } else { pw[0] });
        i >>= 1;
    }
    let mut d = md5(&ctx);

    // 1000 rounds.
    for r in 0..1000 {
        let mut c2 = Vec::new();
        if r & 1 == 1 {
            c2.extend_from_slice(pw);
        } else {
            c2.extend_from_slice(&d);
        }
        if r % 3 != 0 {
            c2.extend_from_slice(saltb);
        }
        if r % 7 != 0 {
            c2.extend_from_slice(pw);
        }
        if r & 1 == 1 {
            c2.extend_from_slice(&d);
        } else {
            c2.extend_from_slice(pw);
        }
        d = md5(&c2);
    }

    // Output: 5 groups of 3 bytes -> 4 chars, final byte -> 2 chars.
    const MD5_PERM: [(usize, usize, usize, usize); 5] = [
        (0, 6, 12, 4),
        (1, 7, 13, 4),
        (2, 8, 14, 4),
        (3, 9, 15, 4),
        (4, 10, 5, 4),
    ];
    let mut out = Vec::with_capacity(22);
    for &(x, y, z, n) in &MD5_PERM {
        b64_group(&mut out, d[x], d[y], d[z], n);
    }
    b64_group(&mut out, 0, 0, d[11], 2);
    Some(format!("$1${salt}${}", String::from_utf8_lossy(&out)))
}

/// crypt(3) dispatcher — verifies `password` against `hash`.
fn crypt_verify(password: &str, hash: &str) -> bool {
    if hash.starts_with("$6$") {
        return sha512_crypt(password, hash).as_deref() == Some(hash);
    }
    if hash.starts_with("$1$") {
        return md5_crypt(password, hash).as_deref() == Some(hash);
    }
    // DES or unknown — unsupported.
    false
}

// ========================= passwd/shadow =========================

#[derive(Debug)]
struct PasswdEntry {
    name: String,
    shell: String,
}

fn parse_passwd_line(line: &str) -> Option<(String, String)> {
    let f: Vec<&str> = line.split(':').collect();
    if f.len() < 7 {
        return None;
    }
    Some((f[0].to_string(), f[6].to_string()))
}

fn passwd_entry(user: &str, root: &Path) -> Option<PasswdEntry> {
    let body = fs::read_to_string(root.join("etc/passwd")).ok()?;
    for line in body.lines() {
        if let Some((name, shell)) = parse_passwd_line(line) {
            if name == user {
                return Some(PasswdEntry { name, shell });
            }
        }
    }
    None
}

/// Look up the shadow hash for `user`. Tries /etc/shadow first
/// (requires privilege); falls back to the passwd field.
fn shadow_hash(user: &str, root: &Path) -> Result<String, String> {
    if let Ok(body) = fs::read_to_string(root.join("etc/shadow")) {
        for line in body.lines() {
            let mut it = line.split(':');
            if it.next() == Some(user) {
                return it
                    .next()
                    .map(|s| s.to_string())
                    .ok_or_else(|| "malformed shadow line".to_string());
            }
        }
        return Err(format!("user '{user}' not in shadow database"));
    }
    // Fall back to /etc/passwd password field.
    let body = fs::read_to_string(root.join("etc/passwd"))
        .map_err(|e| format!("cannot read {}: {e}", root.join("etc/passwd").display()))?;
    for line in body.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 2 && f[0] == user {
            return Ok(f[1].to_string());
        }
    }
    Err(format!("user '{user}' not found"))
}

fn read_password() -> Result<String, String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("stdin read failed: {e}"))?;
    Ok(buf.trim_end_matches(['\r', '\n']).to_string())
}

fn authenticate(user: &str, password: &str, root: &Path) -> Result<PasswdEntry, String> {
    let entry = passwd_entry(user, root)
        .ok_or_else(|| format!("user '{user}' not found in passwd database"))?;
    let hash = shadow_hash(user, root)?;
    match hash.as_str() {
        "!" | "*" | "!!" => Err(format!("account '{user}' is locked")),
        "" | "x" => Err("shadow database unavailable and passwd has no password".into()),
        h if h.starts_with("$6$") || h.starts_with("$1$") => {
            if crypt_verify(password, h) {
                Ok(entry)
            } else {
                Err("authentication failed".into())
            }
        }
        _ => Err(format!("unsupported password hash format for '{user}'")),
    }
}

fn root_dir() -> &'static Path {
    Path::new("/")
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let Some(first) = args.next() else {
        print!("{USAGE}");
        return Ok(());
    };
    match first.as_str() {
        "--help" | "-h" | "help" => {
            print!("{USAGE}");
            Ok(())
        }
        "--version" | "-V" => {
            println!("{VERSION}");
            Ok(())
        }
        "--shell" => {
            let user = args.next().ok_or("--shell requires <user>")?;
            let e = passwd_entry(&user, root_dir())
                .ok_or_else(|| format!("user '{user}' not found"))?;
            println!(
                "{}",
                if e.shell.is_empty() {
                    "/bin/sh"
                } else {
                    &e.shell
                }
            );
            Ok(())
        }
        "--check" => {
            let user = args.next().ok_or("--check requires <user>")?;
            let pw = read_password()?;
            match authenticate(&user, &pw, root_dir()) {
                Ok(_) => {
                    println!("ok");
                    Ok(())
                }
                Err(e) => {
                    eprintln!("{e}");
                    exit(1);
                }
            }
        }
        user => {
            let pw = read_password()?;
            let entry = authenticate(user, &pw, root_dir())?;
            eprintln!("sigmaos-login: authenticated {}", entry.name);
            let shell = if entry.shell.is_empty() {
                "/bin/sh"
            } else {
                entry.shell.as_str()
            };
            let status = Command::new(shell)
                .status()
                .map_err(|e| format!("cannot spawn {shell}: {e}"))?;
            exit(status.code().unwrap_or(1));
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sigmaos-login: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha512_known_vector() {
        // FIPS 180-4: SHA-512("abc")
        let d = sha512(b"abc");
        assert_eq!(hex(&d[..8]), "ddaf35a193617aba");
    }

    #[test]
    fn md5_known_vector() {
        // RFC 1321: MD5("abc")
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn sha512crypt_matches_openssl() {
        // Generated via `openssl passwd -6 -salt testsalt123 password`
        let hash = "$6$testsalt123$IJDMXc5r0Wxt7xmxxc3boIUTB/6hu0ZVtRQE5acuORi8t7NKYUTEGQadrjWTnky/h/YB/52eWLGD66AgRMjkr0";
        assert!(sha512_crypt("password", hash).is_some());
        assert_eq!(sha512_crypt("password", hash).as_deref(), Some(hash));
        assert!(crypt_verify("password", hash));
        assert!(!crypt_verify("wrongpass", hash));
    }

    #[test]
    fn md5crypt_matches_openssl() {
        // Generated via `openssl passwd -1 -salt testsalt password`
        let hash = "$1$testsalt$HqSbBhxwpv7HZyOt/RV.B1";
        assert_eq!(md5_crypt("password", "$1$testsalt"), Some(hash.to_string()));
        assert!(crypt_verify("password", hash));
        assert!(!crypt_verify("wrongpass", hash));
    }

    #[test]
    fn passwd_parse_extracts_shell() {
        let (name, shell) =
            parse_passwd_line("alice:x:1000:1000:Alice:/home/alice:/bin/bash").unwrap();
        assert_eq!(name, "alice");
        assert_eq!(shell, "/bin/bash");
        assert!(parse_passwd_line("bad").is_none());
    }

    #[test]
    fn authenticate_rejects_locked_and_unknown() {
        let dir = env::temp_dir().join(format!("sigmaos-login-{}", std::process::id()));
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(
            dir.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nlocked:!:1001:100:Locked:/home/locked:/bin/sh\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/shadow"),
            "root:$6$salt$hash:19000:0:99999:7:::\nlocked:!:19000:0:99999:7:::\n",
        )
        .unwrap();
        assert!(authenticate("root", "x", &dir).is_err()); // bad hash -> unsupported? $6$ tries verify
        assert!(authenticate("locked", "x", &dir)
            .unwrap_err()
            .contains("locked"));
        assert!(authenticate("ghost", "x", &dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
