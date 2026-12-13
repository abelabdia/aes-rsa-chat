def xor_matrices(a, b):
    """
    XOR two matrices of the same dimensions.
    Elements can be ints (0x2b) or hex strings ("2b").
    Returns a matrix of ints.
    """
    if len(a) != len(b) or any(len(ra) != len(rb) for ra, rb in zip(a, b)):
        raise ValueError("Matrices must have the same dimensions")

    def to_int(x):
        return int(x, 16) if isinstance(x, str) else x

    return [
        [to_int(x) ^ to_int(y) for x, y in zip(row_a, row_b)]
        for row_a, row_b in zip(a, b)
    ]


def print_hex_matrix(m):
    """Pretty-print a matrix as hex bytes."""
    for row in m:
        print(" ".join(f"{v:02x}" for v in row))

def bytes_to_state(block):
    """16 bytes -> 4x4 state (column-major, as AES requires)."""
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]

def state_to_bytes(state):
    """4x4 state -> 16 bytes."""
    return bytes(state[r][c] for c in range(4) for r in range(4))
#ggjgjjiuhicuehiwuhedliulfihusunfdkelfksuenlkfnselkuflskeflksenflkneskfekfblkblsbls:OWEIdsnjkxljnskleblfiueuiflnsienjldsunleufns,kenlfns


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

# Inverse S-box, built automatically (needed later for decryption)
INV_SBOX = [0] * 256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i


def sub_bytes(state):
    """Replace each byte of the state with its S-box value."""
    return [[SBOX[b] for b in row] for row in state]


def inv_sub_bytes(state):
    """Inverse operation (for decryption)."""
    return [[INV_SBOX[b] for b in row] for row in state]


#kwjdnkaw.dlakwmldkalwidjl.wnkjbc,fbv,hreuroei;JF;xm;ldkn;cjdsnekfndjn.s,m,dfn.,esn.flsnlefl.sen.fd.,cmd c.en.l;feoisjoijfoeijfoeisjf;sifj;:joi

def shift_rows(state):
    """Rotate row r of the state left by r positions."""
    return [row[r:] + row[:r] for r, row in enumerate(state)]


def inv_shift_rows(state):
    """Inverse operation (for decryption): rotate row r right by r."""
    return [row[-r:] + row[:-r] if r else row[:] for r, row in enumerate(state)]

#;oiwjd;oaijw;wDIJ:oidjJOWIJdlksa;lkd;lakwj;odiaj;JWIdj;lajd;lJWOIdjlJ>LKMDLkmslkJ:WOId;Lsn;lns;LJD:lwij;dlj;KS;dlk;walJ:OWIdj;SJ;lkx;lkasNDJWhd;oiw:LKSD;lk

def xtime(b):
    """Multiply by x (i.e. by 2) in GF(2^8), reducing with x^8 + x^4 + x^3 + x + 1 (0x11b)."""
    b <<= 1
    if b & 0x100:
        b ^= 0x11b
    return b


def gmul(a, b):
    """Multiply two bytes in GF(2^8) (shift-and-add using xtime)."""
    result = 0
    while b:
        if b & 1:
            result ^= a      # "addition" in GF(2^8) is XOR
        a = xtime(a)
        b >>= 1
    return result


MIX_MATRIX = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]

INV_MIX_MATRIX = [
    [14, 11, 13,  9],
    [ 9, 14, 11, 13],
    [13,  9, 14, 11],
    [11, 13,  9, 14],
]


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
    """Inverse operation (for decryption)."""
    return _mix(state, INV_MIX_MATRIX)


RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

def key_expansion(key):
    """
    key: 16 bytes. Returns 11 round keys, each a 4x4 state matrix
    (column-major, like the state).
    """
    w = [list(key[4 * i: 4 * i + 4]) for i in range(4)]

    for i in range(4, 44):
        temp = w[i - 1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]              # RotWord
            temp = [SBOX[b] for b in temp]          # SubWord
            temp[0] ^= RCON[i // 4 - 1]             # XOR with Rcon
        w.append([a ^ b for a, b in zip(w[i - 4], temp)])

    round_keys = []
    for r in range(11):
        words = w[4 * r: 4 * r + 4]
        round_keys.append([[words[c][row] for c in range(4)] for row in range(4)])
    return round_keys

def key_expansion(key):
    """Returns Nr+1 round keys (4x4 matrices) for a 16, 24 or 32-byte key."""
    if len(key) not in (16, 24, 32):
        raise ValueError("Key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    total = 4 * (nr + 1)

    w = [list(key[4 * i: 4 * i + 4]) for i in range(nk)]
    for i in range(nk, total):
        temp = w[i - 1][:]
        if i % nk == 0:
            temp = temp[1:] + temp[:1]                  # RotWord
            temp = [SBOX[b] for b in temp]              # SubWord
            temp[0] ^= RCON[i // nk - 1]                # Rcon
        elif nk > 6 and i % nk == 4:                    # extra step, AES-256 only
            temp = [SBOX[b] for b in temp]
        w.append([a ^ b for a, b in zip(w[i - nk], temp)])

    return [
        [[w[4 * r + c][row] for c in range(4)] for row in range(4)]
        for r in range(nr + 1)
    ]


def encrypt_block(plaintext, key, rk=None):
    """Encrypt one 16-byte block. Pass rk (from key_expansion) to avoid recomputing it."""
    rk = rk or key_expansion(key)
    nr = len(rk) - 1
    state = bytes_to_state(plaintext)

    state = xor_matrices(state, rk[0])
    for r in range(1, nr):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = xor_matrices(state, rk[r])

    state = sub_bytes(state)
    state = shift_rows(state)
    state = xor_matrices(state, rk[nr])
    return state_to_bytes(state)


def decrypt_block(ciphertext, key, rk=None):
    rk = rk or key_expansion(key)
    nr = len(rk) - 1
    state = bytes_to_state(ciphertext)

    state = xor_matrices(state, rk[nr])
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)

    for r in range(nr - 1, 0, -1):
        state = xor_matrices(state, rk[r])
        state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)

    state = xor_matrices(state, rk[0])
    return state_to_bytes(state)

import os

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

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def encrypt_cbc(plaintext, key):
    rk = key_expansion(key)
    iv = os.urandom(16)
    data = pad(plaintext)
    prev = iv
    out = b""
    for i in range(0, len(data), 16):
        block = xor_bytes(data[i:i + 16], prev)
        prev = encrypt_block(block, key, rk)
        out += prev
    return iv + out

def decrypt_cbc(data, key):
    if len(data) < 32 or len(data) % 16 != 0:
        raise ValueError("Invalid ciphertext length")
    rk = key_expansion(key)
    iv, ct = data[:16], data[16:]
    prev = iv
    out = b""
    for i in range(0, len(ct), 16):
        block = ct[i:i + 16]
        out += xor_bytes(decrypt_block(block, key, rk), prev)
        prev = block
    return unpad(out)

import os, math, hashlib, secrets

def is_probable_prime(n, rounds=40):
    """Miller-Rabin primality test."""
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
        # force the top two bits (so p*q has the full length) and the lowest bit (odd)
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
    n = p * q
    d = pow(e, -1, phi)          # modular inverse (Python 3.8+)
    return (n, e), (n, d)

HLEN = 32  # SHA-256 output size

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
    ps = bytes(k - len(msg) - 2 * HLEN - 2)
    db = lhash + ps + b"\x01" + msg
    seed = os.urandom(HLEN)
    masked_db = xor_bytes(db, mgf1(seed, k - HLEN - 1))
    masked_seed = xor_bytes(seed, mgf1(masked_db, HLEN))
    return b"\x00" + masked_seed + masked_db

def oaep_decode(em, k, label=b""):
    err = ValueError("RSA decryption error")     # same error for every failure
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

