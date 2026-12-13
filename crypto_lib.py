"""
crypto_lib.py - AES-128/192/256 (CBC) + RSA-OAEP + RSA signatures, written from scratch.
FOR LEARNING ONLY: not hardened against timing attacks.
"""
import os, math, hashlib, hmac, secrets, struct

# ---------------------------------------------------------------- helpers
def xor_matrices(a, b):
    if len(a) != len(b) or any(len(ra) != len(rb) for ra, rb in zip(a, b)):
        raise ValueError("Matrices must have the same dimensions")
    to_int = lambda x: int(x, 16) if isinstance(x, str) else x
    return [[to_int(x) ^ to_int(y) for x, y in zip(ra, rb)] for ra, rb in zip(a, b)]

def print_hex_matrix(m):
    for row in m:
        print(" ".join(f"{v:02x}" for v in row))

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def bytes_to_state(block):
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]

def state_to_bytes(state):
    return bytes(state[r][c] for c in range(4) for r in range(4))

# ---------------------------------------------------------------- S-box
SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

# ---------------------------------------------------------------- round operations
def sub_bytes(state):
    return [[SBOX[b] for b in row] for row in state]

def inv_sub_bytes(state):
    return [[INV_SBOX[b] for b in row] for row in state]

def shift_rows(state):
    return [row[r:] + row[:r] for r, row in enumerate(state)]

def inv_shift_rows(state):
    return [row[-r:] + row[:-r] if r else row[:] for r, row in enumerate(state)]

def xtime(b):
    b <<= 1
    if b & 0x100:
        b ^= 0x11b
    return b

def gmul(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result

MIX_MATRIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
INV_MIX_MATRIX = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]

def _mix(state, matrix):
    result = [[0] * 4 for _ in range(4)]
    for c in range(4):
        for r in range(4):
            v = 0
            for k in range(4):
                v ^= gmul(matrix[r][k], state[k][c])
            result[r][c] = v
    return result

def mix_columns(state):
    return _mix(state, MIX_MATRIX)

def inv_mix_columns(state):
    return _mix(state, INV_MIX_MATRIX)

# ---------------------------------------------------------------- T-tables + fast block cipher
_BLOCK_STRUCT = struct.Struct(">4I")

TE0 = [0] * 256
TE1 = [0] * 256
TE2 = [0] * 256
TE3 = [0] * 256
TD0 = [0] * 256
TD1 = [0] * 256
TD2 = [0] * 256
TD3 = [0] * 256

for _x in range(256):
    _s = SBOX[_x]
    _s2 = xtime(_s)
    _s3 = _s2 ^ _s
    TE0[_x] = (_s2 << 24) | (_s << 16) | (_s << 8) | _s3
    TE1[_x] = (_s3 << 24) | (_s2 << 16) | (_s << 8) | _s
    TE2[_x] = (_s << 24) | (_s3 << 16) | (_s2 << 8) | _s
    TE3[_x] = (_s << 24) | (_s << 16) | (_s3 << 8) | _s2

    _is = INV_SBOX[_x]
    _e = gmul(14, _is)
    _b = gmul(11, _is)
    _d = gmul(13, _is)
    _9 = gmul(9, _is)
    TD0[_x] = (_e << 24) | (_9 << 16) | (_d << 8) | _b
    TD1[_x] = (_b << 24) | (_e << 16) | (_9 << 8) | _d
    TD2[_x] = (_d << 24) | (_b << 16) | (_e << 8) | _9
    TD3[_x] = (_9 << 24) | (_d << 16) | (_b << 8) | _e

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _expand_words(key):
    if len(key) not in (16, 24, 32):
        raise ValueError("Key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    total = 4 * (nr + 1)
    w = [list(key[4 * i: 4 * i + 4]) for i in range(nk)]
    for i in range(nk, total):
        temp = w[i - 1][:]
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]
        w.append([a ^ b for a, b in zip(w[i - nk], temp)])
    return [(b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3] for b in w], nr


def _words_from_rk(rk):
    nr = len(rk) - 1
    words = []
    for mat in rk:
        for c in range(4):
            words.append((mat[0][c] << 24) | (mat[1][c] << 16) | (mat[2][c] << 8) | mat[3][c])
    return words, nr


def _inv_round_words(enc_words, nr):
    irk = list(enc_words[4 * nr: 4 * (nr + 1)])
    for r in range(nr - 1, 0, -1):
        base = 4 * r
        for c in range(4):
            w = enc_words[base + c]
            irk.append(
                TD0[SBOX[(w >> 24) & 0xFF]]
                ^ TD1[SBOX[(w >> 16) & 0xFF]]
                ^ TD2[SBOX[(w >> 8) & 0xFF]]
                ^ TD3[SBOX[w & 0xFF]]
            )
    irk.extend(enc_words[0:4])
    return irk


def _enc_block_words(s0, s1, s2, s3, words, nr):
    t0 = s0 ^ words[0]
    t1 = s1 ^ words[1]
    t2 = s2 ^ words[2]
    t3 = s3 ^ words[3]
    te0, te1, te2, te3 = TE0, TE1, TE2, TE3
    for r in range(1, nr):
        base = r * 4
        n0 = te0[(t0 >> 24) & 0xFF] ^ te1[(t1 >> 16) & 0xFF] ^ te2[(t2 >> 8) & 0xFF] ^ te3[t3 & 0xFF] ^ words[base]
        n1 = te0[(t1 >> 24) & 0xFF] ^ te1[(t2 >> 16) & 0xFF] ^ te2[(t3 >> 8) & 0xFF] ^ te3[t0 & 0xFF] ^ words[base + 1]
        n2 = te0[(t2 >> 24) & 0xFF] ^ te1[(t3 >> 16) & 0xFF] ^ te2[(t0 >> 8) & 0xFF] ^ te3[t1 & 0xFF] ^ words[base + 2]
        n3 = te0[(t3 >> 24) & 0xFF] ^ te1[(t0 >> 16) & 0xFF] ^ te2[(t1 >> 8) & 0xFF] ^ te3[t2 & 0xFF] ^ words[base + 3]
        t0, t1, t2, t3 = n0, n1, n2, n3
    base = nr * 4
    sb = SBOX
    r0 = ((sb[(t0 >> 24) & 0xFF] << 24) | (sb[(t1 >> 16) & 0xFF] << 16) | (sb[(t2 >> 8) & 0xFF] << 8) | sb[t3 & 0xFF]) ^ words[base]
    r1 = ((sb[(t1 >> 24) & 0xFF] << 24) | (sb[(t2 >> 16) & 0xFF] << 16) | (sb[(t3 >> 8) & 0xFF] << 8) | sb[t0 & 0xFF]) ^ words[base + 1]
    r2 = ((sb[(t2 >> 24) & 0xFF] << 24) | (sb[(t3 >> 16) & 0xFF] << 16) | (sb[(t0 >> 8) & 0xFF] << 8) | sb[t1 & 0xFF]) ^ words[base + 2]
    r3 = ((sb[(t3 >> 24) & 0xFF] << 24) | (sb[(t0 >> 16) & 0xFF] << 16) | (sb[(t1 >> 8) & 0xFF] << 8) | sb[t2 & 0xFF]) ^ words[base + 3]
    return r0, r1, r2, r3


def _dec_block_words(s0, s1, s2, s3, irk, nr):
    t0 = s0 ^ irk[0]
    t1 = s1 ^ irk[1]
    t2 = s2 ^ irk[2]
    t3 = s3 ^ irk[3]
    td0, td1, td2, td3 = TD0, TD1, TD2, TD3
    for r in range(1, nr):
        base = r * 4
        n0 = td0[(t0 >> 24) & 0xFF] ^ td1[(t3 >> 16) & 0xFF] ^ td2[(t2 >> 8) & 0xFF] ^ td3[t1 & 0xFF] ^ irk[base]
        n1 = td0[(t1 >> 24) & 0xFF] ^ td1[(t0 >> 16) & 0xFF] ^ td2[(t3 >> 8) & 0xFF] ^ td3[t2 & 0xFF] ^ irk[base + 1]
        n2 = td0[(t2 >> 24) & 0xFF] ^ td1[(t1 >> 16) & 0xFF] ^ td2[(t0 >> 8) & 0xFF] ^ td3[t3 & 0xFF] ^ irk[base + 2]
        n3 = td0[(t3 >> 24) & 0xFF] ^ td1[(t2 >> 16) & 0xFF] ^ td2[(t1 >> 8) & 0xFF] ^ td3[t0 & 0xFF] ^ irk[base + 3]
        t0, t1, t2, t3 = n0, n1, n2, n3
    base = nr * 4
    isb = INV_SBOX
    r0 = ((isb[(t0 >> 24) & 0xFF] << 24) | (isb[(t3 >> 16) & 0xFF] << 16) | (isb[(t2 >> 8) & 0xFF] << 8) | isb[t1 & 0xFF]) ^ irk[base]
    r1 = ((isb[(t1 >> 24) & 0xFF] << 24) | (isb[(t0 >> 16) & 0xFF] << 16) | (isb[(t3 >> 8) & 0xFF] << 8) | isb[t2 & 0xFF]) ^ irk[base + 1]
    r2 = ((isb[(t2 >> 24) & 0xFF] << 24) | (isb[(t1 >> 16) & 0xFF] << 16) | (isb[(t0 >> 8) & 0xFF] << 8) | isb[t3 & 0xFF]) ^ irk[base + 2]
    r3 = ((isb[(t3 >> 24) & 0xFF] << 24) | (isb[(t2 >> 16) & 0xFF] << 16) | (isb[(t1 >> 8) & 0xFF] << 8) | isb[t0 & 0xFF]) ^ irk[base + 3]
    return r0, r1, r2, r3


def key_expansion(key):
    words, nr = _expand_words(key)
    out = []
    for r in range(nr + 1):
        base = 4 * r
        cols = [words[base + c] for c in range(4)]
        out.append([[(cols[c] >> (24 - 8 * row)) & 0xFF for c in range(4)] for row in range(4)])
    return out


def encrypt_block(plaintext, key, rk=None):
    words, nr = _words_from_rk(rk) if rk is not None else _expand_words(key)
    s0, s1, s2, s3 = _BLOCK_STRUCT.unpack(plaintext)
    return _BLOCK_STRUCT.pack(*_enc_block_words(s0, s1, s2, s3, words, nr))


def decrypt_block(ciphertext, key, rk=None):
    words, nr = _words_from_rk(rk) if rk is not None else _expand_words(key)
    irk = _inv_round_words(words, nr)
    s0, s1, s2, s3 = _BLOCK_STRUCT.unpack(ciphertext)
    return _BLOCK_STRUCT.pack(*_dec_block_words(s0, s1, s2, s3, irk, nr))


# ---------------------------------------------------------------- CBC mode
def pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def unpad(data):
    if not data or len(data) % 16 != 0:
        raise ValueError("Invalid data length")
    n = data[-1]
    if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("Invalid padding (wrong key or corrupted data)")
    return data[:-n]


def encrypt_cbc(plaintext, key):
    """Returns IV + ciphertext."""
    words, nr = _expand_words(key)
    iv = os.urandom(16)
    data = pad(plaintext)
    n_blocks = len(data) // 16
    out = bytearray(16 + len(data))
    out[:16] = iv
    p0, p1, p2, p3 = _BLOCK_STRUCT.unpack(iv)
    unpack_from = _BLOCK_STRUCT.unpack_from
    pack_into = _BLOCK_STRUCT.pack_into
    for i in range(n_blocks):
        off = i * 16
        d0, d1, d2, d3 = unpack_from(data, off)
        p0, p1, p2, p3 = _enc_block_words(d0 ^ p0, d1 ^ p1, d2 ^ p2, d3 ^ p3, words, nr)
        pack_into(out, 16 + off, p0, p1, p2, p3)
    return bytes(out)


def decrypt_cbc(data, key):
    if len(data) < 32 or len(data) % 16 != 0:
        raise ValueError("Invalid ciphertext length")
    words, nr = _expand_words(key)
    irk = _inv_round_words(words, nr)
    n_blocks = (len(data) - 16) // 16
    out = bytearray(len(data) - 16)
    p0, p1, p2, p3 = _BLOCK_STRUCT.unpack_from(data, 0)
    unpack_from = _BLOCK_STRUCT.unpack_from
    pack_into = _BLOCK_STRUCT.pack_into
    for i in range(n_blocks):
        off = 16 + i * 16
        c0, c1, c2, c3 = unpack_from(data, off)
        d0, d1, d2, d3 = _dec_block_words(c0, c1, c2, c3, irk, nr)
        pack_into(out, i * 16, d0 ^ p0, d1 ^ p1, d2 ^ p2, d3 ^ p3)
        p0, p1, p2, p3 = c0, c1, c2, c3
    return unpad(bytes(out))

# ---------------------------------------------------------------- RSA
def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def gen_prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(p):
            return p

def generate_rsa_keys(bits=2048):
    """Returns (public_key, private_key) as ((n, e), (n, d))."""
    e = 65537
    while True:
        p, q = gen_prime(bits // 2), gen_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            break
    return (p * q, e), (p * q, pow(e, -1, phi))

HLEN = 32

def mgf1(seed, length):
    out, counter = b"", 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]

def oaep_encode(msg, k, label=b""):
    if len(msg) > k - 2 * HLEN - 2:
        raise ValueError("Message too long for this RSA key")
    lhash = hashlib.sha256(label).digest()
    db = lhash + bytes(k - len(msg) - 2 * HLEN - 2) + b"\x01" + msg
    seed = os.urandom(HLEN)
    masked_db = xor_bytes(db, mgf1(seed, k - HLEN - 1))
    masked_seed = xor_bytes(seed, mgf1(masked_db, HLEN))
    return b"\x00" + masked_seed + masked_db

def oaep_decode(em, k, label=b""):
    err = ValueError("RSA decryption error")
    if len(em) != k or em[0] != 0:
        raise err
    masked_seed, masked_db = em[1:1 + HLEN], em[1 + HLEN:]
    seed = xor_bytes(masked_seed, mgf1(masked_db, HLEN))
    db = xor_bytes(masked_db, mgf1(seed, k - HLEN - 1))
    if db[:HLEN] != hashlib.sha256(label).digest():
        raise err
    rest = db[HLEN:]
    idx = rest.find(b"\x01")
    if idx < 0 or any(rest[:idx]):
        raise err
    return rest[idx + 1:]

def rsa_encrypt(msg, public_key):
    n, e = public_key
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(oaep_encode(msg, k), "big")
    return pow(m, e, n).to_bytes(k, "big")

def rsa_decrypt(ciphertext, private_key):
    n, d = private_key
    k = (n.bit_length() + 7) // 8
    c = int.from_bytes(ciphertext, "big")
    if len(ciphertext) != k or c >= n:
        raise ValueError("RSA decryption error")
    return oaep_decode(pow(c, d, n).to_bytes(k, "big"), k)

# ---------------------------------------------------------------- RSA signatures
# RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017, section 8.2).
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")

def _pkcs1_v15_encode(msg, k):
    t = _SHA256_DIGEST_INFO + hashlib.sha256(msg).digest()
    if k < len(t) + 11:
        raise ValueError("RSA key too short for a SHA-256 signature")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t

def rsa_sign(msg, private_key):
    """Signs msg (bytes) with private_key (n, d); returns a k-byte signature."""
    n, d = private_key
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(_pkcs1_v15_encode(msg, k), "big")
    return pow(m, d, n).to_bytes(k, "big")

def rsa_verify(msg, signature, public_key):
    """True if signature is a valid signature of msg for public_key (n, e).
    The expected encoding is rebuilt and compared whole (no parsing), which
    avoids the classic PKCS#1 v1.5 signature-forgery parsing bugs."""
    n, e = public_key
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    return hmac.compare_digest(em, _pkcs1_v15_encode(msg, k))


if __name__ == "__main__":
    # FIPS-197 Appendix C known-answer tests
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    tests = {16: "69c4e0d86a7b0430d8cdb78070b4c55a",
             24: "dda97ca4864cdfe06eaf70a0ec0d7191",
             32: "8ea2b7ca516745bfeafc49904b496089"}
    for size, expected in tests.items():
        key = bytes(range(size))
        ct = encrypt_block(pt, key)
        assert ct.hex() == expected, f"AES-{size * 8} failed"
        assert decrypt_block(ct, key) == pt
        print(f"AES-{size * 8} OK")
