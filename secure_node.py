"""
secure_node.py - network + protocol core of the secure chat (no GUI code).

Every device listens for connections (see Listener). A session is one TCP
connection between two devices:

  HOST  the device that was contacted; it chooses the AES session key.
  JOIN  the device that asked to connect; it owns an RSA key pair.

  0. JOIN connects and sends a request with its display name (frame R). The HOST
     user accepts (Y) or declines (D, with a reason) within REQUEST_TIMEOUT.
     JOIN generates its RSA key pair meanwhile.
  1. Once accepted, JOIN sends its RSA PUBLIC key.
  2. HOST creates an AES key (128 bits at first) and sends it wrapped with
     JOIN's public key (RSA-OAEP). Only JOIN can unwrap it.
  3. Messages are AES-CBC encrypted + HMAC-SHA256 authenticated.
  4. If a message fails the HMAC check (tampering), the receiver reports it and
     the HOST replaces the key with a new, bigger one: 128 -> 192 -> 256.
  5. Either side may also request a specific AES size; HOST performs the rekey.

  6. Device identity: each device owns a long-term RSA "identity" key (kept on
     disk). Once the channel is ready, both sides send frame K, encrypted like a
     message: their identity public key and a signature, made with it, of this
     session's key exchange (JOIN's one-time RSA key + the first wrapped AES key)
     and of their role. A man in the middle cannot produce that signature, and a
     recorded proof is useless in another session. The one-time RSA key still
     protects the AES keys, so a stolen identity key does not decrypt old chats.
     R and Y carry the sender's identity id (a claim); once a claim is made, a
     valid K must follow within IDENTITY_TIMEOUT or the connection is closed.

Frame format on the wire: 1 byte type + 4 byte big-endian length + payload.
  P public key   S wrapped session key (epoch + RSA blob)   M message (epoch + packet)
  I image (epoch + packet)                                  V voice/audio (epoch + packet)
  A tamper alert (JOIN -> HOST)                             L level request (JOIN -> HOST)
  N display name (epoch + packet), sent by both sides once the channel is ready
  R connection request (JSON, plaintext: {"v", "name", "id"})
  Y request accepted (JSON, optional: {"id"})                 D request declined
  K identity proof (epoch + packet: JSON {"n", "e", "sig"}), sent by both sides

The NAME is never authenticated: anyone can claim any name. The identity key is:
after a valid K, peer_identity is the device's lasting id. Comparing the safety
number (built from both identity keys) on both screens once is what rules out a
man in the middle on the very first connection.

Every key has an "epoch" number so a message that was already in flight while
the key changed is still read correctly (the previous key is kept for that).

Callbacks are called from the network thread. GUI code must hand the data over
to its own thread (the desktop app uses a queue).
"""
import os, sys, json, socket, struct, subprocess, threading, time, hmac, hashlib

from crypto_lib import (generate_rsa_keys, rsa_encrypt, rsa_decrypt,
                        rsa_sign, rsa_verify, encrypt_cbc, decrypt_cbc)

DEFAULT_PORT = 5000
KEY_LEVELS = [16, 24, 32]             # bytes: AES-128, AES-192, AES-256
TAG_LEN = 32                          # HMAC-SHA256
MAX_FRAME = 16 << 20
MAX_IMAGE_BYTES = 8 << 20
MAX_AUDIO_BYTES = 8 << 20
RSA_EXPONENT = 65537

# LAN discovery (UDP). A waiting HOST answers queries; JOIN broadcasts them.
# Discovery is NOT authenticated: anyone on the network can answer. The RSA
# fingerprint comparison remains the protection against a fake host.
DISCOVERY_PORT = 5099
_DISCO_QUERY = b"AESCHAT-DISCOVER/1"
_DISCO_SIZE = 256                     # queries are padded: a reply is never bigger
NAME_MAX = 32
REQUEST_TIMEOUT = 60                  # s: how long a HOST user has to accept a request
HELLO_TIMEOUT = 10                    # s: a new connection must send its request by then
PORT_RANGE = 10                       # Listener tries DEFAULT_PORT .. DEFAULT_PORT+9
IDENTITY_BITS = 2048                  # long-term identity key
IDENTITY_TIMEOUT = 20                 # s: a claimed identity must be proven by then
_PROOF_LABEL = b"AESCHAT-IDENTITY-PROOF/1"


class TamperError(Exception):
    pass


# ------------------------------------------------------------------ helpers
def fingerprint(public_key):
    """Short, human-comparable fingerprint of an RSA public key."""
    n, e = public_key
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") + e.to_bytes(4, "big")
    h = hashlib.sha256(raw).hexdigest().upper()
    return " ".join(h[i:i + 4] for i in range(0, 20, 4))


def key_id(public_key):
    """Lasting id of an identity key: SHA-256 of the key, 64 hex digits."""
    n, e = public_key
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") + e.to_bytes(4, "big")
    return hashlib.sha256(raw).hexdigest()


def safety_number(id_a, id_b):
    """The same text on both devices: built from both identity ids, in sorted order.
    If both screens show the same number, no one sits in the middle."""
    a, b = sorted((id_a.lower(), id_b.lower()))
    h = hashlib.sha256(b"AESCHAT-SAFETY/1" + bytes.fromhex(a) + bytes.fromhex(b)).hexdigest()
    digits = str(int(h[:30], 16) % 10 ** 30).zfill(30)
    return " ".join(digits[i:i + 5] for i in range(0, 30, 5))


def _is_key_id(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


class Identity:
    """Long-term RSA key pair of this device (see step 6 of the protocol)."""

    def __init__(self, public_key, private_key):
        self.public_key, self.private_key = public_key, private_key
        self.id = key_id(public_key)

    @classmethod
    def generate(cls, bits=IDENTITY_BITS):
        return cls(*generate_rsa_keys(bits))

    @classmethod
    def load_or_create(cls, path, bits=IDENTITY_BITS):
        """Returns (identity, created). The file holds the PRIVATE key: keep it in
        app-private storage."""
        try:
            with open(path, "r", encoding="utf-8") as fp:
                info = json.load(fp)
            n, e, d = int(info["n"], 16), int(info["e"]), int(info["d"], 16)
            ident = cls((n, e), (n, d))
            if not rsa_verify(b"check", rsa_sign(b"check", ident.private_key), ident.public_key):
                raise ValueError("identity key file is inconsistent")
            return ident, False
        except FileNotFoundError:
            pass
        ident = cls.generate(bits)
        ident.save(path)
        return ident, True

    def save(self, path):
        folder = os.path.dirname(os.path.abspath(path))
        os.makedirs(folder, exist_ok=True)
        n, e = self.public_key
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fp:
            json.dump({"v": 1, "n": format(n, "x"), "e": e, "d": format(self.private_key[1], "x")}, fp)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    def sign(self, data):
        return rsa_sign(data, self.private_key)


def clean_name(value, limit=NAME_MAX):
    """Display names: printable characters only, single spaces, limited length."""
    text = "".join(c if c.isprintable() else " " for c in str(value or ""))
    return " ".join(text.split())[:limit]


def _getprop(prop):
    try:
        out = subprocess.run(["getprop", prop], capture_output=True, text=True, timeout=2)
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _is_android():
    return hasattr(sys, "getandroidapilevel") or "ANDROID_ROOT" in os.environ


def device_name():
    """Human-readable name of this device (the phone model on Android)."""
    if _is_android():
        model = (_getprop("ro.product.marketname") or _getprop("ro.product.vendor.marketname")
                 or _getprop("ro.product.model"))
        brand = _getprop("ro.product.manufacturer")
        if model:
            if brand and not model.lower().startswith(brand.lower()):
                model = f"{brand.capitalize()} {model}"
            return clean_name(model)
        return "Android"
    name = clean_name(socket.gethostname())
    return name if name and name.lower() != "localhost" else "Appareil"


def local_ips():
    """IP addresses of this machine on the local network."""
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))          # no packet is actually sent
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        ips.update(i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None,
                                                       socket.AF_INET))
    except OSError:
        pass
    ips.discard("127.0.0.1")
    return sorted(ips) or ["127.0.0.1"]


class _DiscoveryResponder:
    """Answers discovery queries so that other devices list this one."""

    def __init__(self, tcp_port, name=None, node_id=None, key=None):
        self._port = tcp_port
        self._id = node_id or os.urandom(6).hex()
        self._key = (key or "")[:32]          # identity id hint (a claim, proven only on connection)
        self.set_name(name)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", DISCOVERY_PORT))
        sock.settimeout(0.5)
        self._sock = sock
        self._stopped = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self._stopped.is_set():
            try:
                data, addr = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                if self._stopped.is_set():
                    break
                continue                      # e.g. Windows ICMP "port unreachable" reset
            if len(data) >= _DISCO_SIZE and data.startswith(_DISCO_QUERY):
                try:
                    self._sock.sendto(self._reply, addr)
                except OSError:
                    pass

    def set_name(self, name):
        device = device_name()
        info = {"app": "aes-chat", "v": 1, "id": self._id,
                "name": clean_name(name) or device, "device": device, "port": self._port}
        if self._key:
            info["key"] = self._key
        reply = json.dumps(info, separators=(",", ":"), ensure_ascii=False).encode()
        while len(reply) > _DISCO_SIZE:                 # very long non-Latin names
            info["name"], info["device"] = info["name"][:-1], info["device"][:-1]
            reply = json.dumps(info, separators=(",", ":"), ensure_ascii=False).encode()
        self._reply = reply

    def stop(self):
        self._stopped.set()
        try:
            self._sock.close()
        except OSError:
            pass


def discover_hosts(timeout=1.0, port=DISCOVERY_PORT):
    """JOIN side: broadcasts a query and returns the hosts that answered.

    Each result is {"ip", "port", "name", "device", "id", "key"}; the same host seen on
    several interfaces is reported once (a LAN address is preferred over loopback).
    "key" is the start of the host's identity id ("" for older apps): a claim, only
    proven once connected.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    found = {}
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", 0))
        targets = {"255.255.255.255", "127.0.0.1"}
        for ip in local_ips():
            parts = ip.split(".")
            if len(parts) == 4 and parts[0] != "127":
                targets.add(".".join(parts[:3] + ["255"]))   # directed /24 broadcast
        query = _DISCO_QUERY.ljust(_DISCO_SIZE, b"\0")
        for target in targets:
            try:
                sock.sendto(query, (target, port))
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                break
            except OSError:
                continue
            try:
                info = json.loads(data.decode())
                host_port = int(info["port"])
                host_id = str(info["id"])[:32]
                name = clean_name(info.get("name")) or addr[0]
                device = clean_name(info.get("device"))
                key = str(info.get("key") or "").lower()[:32]
                if not all(c in "0123456789abcdef" for c in key):
                    key = ""
                if info.get("app") != "aes-chat" or not 1 <= host_port <= 65535:
                    continue
            except (ValueError, KeyError, TypeError, UnicodeDecodeError, AttributeError):
                continue
            prev = found.get(host_id)
            if prev is None or (prev["ip"].startswith("127.") and not addr[0].startswith("127.")):
                found[host_id] = {"ip": addr[0], "port": host_port, "name": name,
                                  "device": device, "id": host_id, "key": key}
    finally:
        sock.close()
    return sorted(found.values(), key=lambda h: (h["name"].lower(), h["ip"]))


def _bind_server(port, tries=PORT_RANGE):
    """Listening TCP socket on the first free port in port .. port+tries-1."""
    last = None
    for candidate in range(port, min(port + tries, 65536)):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):    # Windows: refuse a shared port
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", candidate))
            srv.listen(4)
            return srv, candidate
        except OSError as exc:
            srv.close()
            last = exc
    raise last or OSError("no free port")


class Listener:
    """Always-on TCP listener: every device can receive connection requests.

    on_incoming(conn, addr) is called from the listener thread for each new
    connection; hand it to SecureNode("host").start_incoming(). With
    discoverable=True the device also answers LAN discovery (see discover_hosts).
    """

    def __init__(self, port=DEFAULT_PORT, name=None, on_incoming=None, discoverable=True,
                 identity_id=None):
        self.id = os.urandom(6).hex()
        self.identity_id = identity_id        # announced in discovery replies (a hint)
        self.name = clean_name(name) or device_name()
        self.on_incoming = on_incoming or _NOOP
        self._server, self.port = _bind_server(port)
        self._server.settimeout(0.5)
        self._disco = None
        self.discovery_error = None
        self._closed = threading.Event()
        self.set_discoverable(discoverable)
        threading.Thread(target=self._run, daemon=True).start()

    @property
    def discoverable(self):
        return self._disco is not None

    def set_discoverable(self, enabled):
        """Shows or hides this device in other devices' lists (it stays reachable by IP)."""
        if enabled and self._disco is None and not self._closed.is_set():
            try:
                self._disco = _DiscoveryResponder(self.port, self.name, self.id, self.identity_id)
                self.discovery_error = None
            except OSError as exc:
                self.discovery_error = str(exc)
        elif not enabled and self._disco is not None:
            self._disco.stop()
            self._disco = None
        return self.discoverable

    def set_name(self, name):
        self.name = clean_name(name) or device_name()
        if self._disco is not None:
            self._disco.set_name(self.name)

    def _run(self):
        while not self._closed.is_set():
            try:
                conn, addr = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._closed.is_set():
                    break
                time.sleep(0.2)
                continue
            try:
                self.on_incoming(conn, addr)
            except Exception:
                conn.close()

    def close(self):
        self._closed.set()
        self.set_discoverable(False)
        try:
            self._server.close()
        except OSError:
            pass


def _mac_key(key):
    return hashlib.sha256(b"mac-key" + key).digest()


def seal(plaintext, key):
    """AES-CBC encrypt, then HMAC the ciphertext (encrypt-then-MAC)."""
    ct = encrypt_cbc(plaintext, key)
    return ct + hmac.new(_mac_key(key), ct, hashlib.sha256).digest()


def open_sealed(packet, key):
    if len(packet) < TAG_LEN + 32:
        raise TamperError("packet too short")
    ct, tag = packet[:-TAG_LEN], packet[-TAG_LEN:]
    if not hmac.compare_digest(tag, hmac.new(_mac_key(key), ct, hashlib.sha256).digest()):
        raise TamperError("integrity check failed")
    return decrypt_cbc(ct, key)


# ------------------------------------------------------------------ benchmarks
def benchmark_aes(data_len, repeats=3):
    """Best-of-N CBC encrypt/decrypt time (ms) for each AES key size."""
    data = os.urandom(data_len)
    out = {}
    for size in KEY_LEVELS:
        key = os.urandom(size)
        enc, dec = [], []
        for _ in range(repeats):
            t0 = time.perf_counter()
            ct = encrypt_cbc(data, key)
            enc.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            pt = decrypt_cbc(ct, key)
            dec.append(time.perf_counter() - t0)
            assert pt == data
        out[size * 8] = (min(enc) * 1000, min(dec) * 1000)
    return out


def benchmark_rsa(bits, repeats=3):
    """Generates a temporary key pair; returns (keygen_ms, encrypt_ms, decrypt_ms)."""
    t0 = time.perf_counter()
    pub, priv = generate_rsa_keys(bits)
    keygen = (time.perf_counter() - t0) * 1000
    key = os.urandom(32)
    enc, dec = [], []
    for _ in range(repeats):
        t0 = time.perf_counter()
        blob = rsa_encrypt(key, pub)
        enc.append(time.perf_counter() - t0)
        t0 = time.perf_counter()
        assert rsa_decrypt(blob, priv) == key
        dec.append(time.perf_counter() - t0)
    return keygen, min(enc) * 1000, min(dec) * 1000


# ------------------------------------------------------------------ the node
_NOOP = lambda *a, **k: None


class SecureNode:
    EVENTS = ("on_chat", "on_image", "on_audio", "on_wire", "on_system", "on_level",
              "on_timing", "on_ready", "on_closed", "on_fingerprint", "on_peer_name",
              "on_request", "on_identity")
    # on_chat(text, mine)            on_image(data, filename, mine)
    # on_audio(data, filename, duration_ms, mine)
    # on_wire(text)                  on_system(text)                  on_level(bits)
    # on_timing(kind, bits, ms, nbytes)  kind = encrypt|decrypt
    # on_ready()                     on_closed(reason)                on_fingerprint(text)
    # on_peer_name(name)             the other side's display name (after on_ready)
    # on_request(name, ip)           HOST: someone asks to connect; call accept() or decline()
    #                                (peer_claimed_id holds the identity id it claims, if any)
    # on_identity(peer_id, safety)   the other device PROVED its identity key (after on_ready)

    def __init__(self, role, rsa_bits=2048, name=None, identity=None, **callbacks):
        if role not in ("host", "join"):
            raise ValueError("role must be 'host' or 'join'")
        if rsa_bits < 1024:
            raise ValueError("RSA key must be at least 1024 bits")
        unknown = set(callbacks) - set(self.EVENTS)
        if unknown:
            raise TypeError(f"unknown callbacks: {unknown}")
        for event in self.EVENTS:
            setattr(self, event, callbacks.get(event, _NOOP))
        self.role, self.rsa_bits = role, rsa_bits
        self.name = clean_name(name) or device_name()
        self.peer_name = None
        self.identity = identity             # my Identity, or None (older apps)
        self.peer_claimed_id = None          # identity id announced in R / Y (not proven)
        self.peer_identity = None            # identity id proven by frame K
        self.peer_identity_key = None
        self.safety = None                   # safety number, once both identities are known
        self._transcript = None              # what the identity proofs sign
        self._identity_timer = None
        self.sock = self._server = None
        self._disco = None
        self.public_key = self.private_key = self.peer_public = None
        self.level, self.epoch, self.keys = 0, 0, {}
        self.ready = False
        self.closed = False
        self.peer_ip = None
        self.requested = False               # HOST: the request frame arrived
        self.accepted = False                # request accepted (both roles)
        self._decided = False
        self._keys_ready = False             # JOIN: RSA key pair generated
        self._auto_accept = False
        self._handshake_lock = threading.Lock()
        self._timer = None
        self.ready_event = threading.Event()
        self.closed_event = threading.Event()
        self._send_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._close_lock = threading.Lock()

    @property
    def aes_bits(self):
        return KEY_LEVELS[self.level] * 8

    # ---------------------------------------------------------- connecting
    def start_host(self, port=DEFAULT_PORT, advertise=True, auto_accept=True):
        """Waits for ONE peer (older single-session apps). Raises OSError at once if
        the port cannot be used. The first request is accepted automatically unless
        auto_accept=False (then on_request is called).

        With advertise=True the host also answers LAN discovery queries
        (see discover_hosts) until a peer connects.
        """
        if self.role != "host":
            raise ValueError("start_host needs role 'host'")
        self._auto_accept = auto_accept
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(1)
        srv.settimeout(0.5)                  # so close() can stop the wait
        self._server = srv
        if advertise:
            try:
                self._disco = _DiscoveryResponder(port, self.name)
                self.on_wire(f"[NET] visible on the network (discovery UDP {DISCOVERY_PORT})")
            except OSError as exc:
                self.on_wire(f"[NET] network discovery unavailable ({exc}); join by IP")
        threading.Thread(target=self._host_thread, daemon=True).start()

    def _stop_discovery(self):
        if self._disco is not None:
            self._disco.stop()
            self._disco = None

    def start_join(self, ip, port=DEFAULT_PORT):
        threading.Thread(target=self._join_thread, args=(ip, port), daemon=True).start()

    def _host_thread(self):
        conn = None
        while not self.closed and conn is None:
            try:
                conn, addr = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
        if conn is None:
            return
        self._stop_discovery()
        self._server.close()
        self._serve_incoming(conn, addr, self._auto_accept)

    def start_incoming(self, conn, addr, auto_accept=False):
        """HOST: takes over a connection accepted by a Listener."""
        if self.role != "host":
            raise ValueError("start_incoming needs role 'host'")
        threading.Thread(target=self._serve_incoming, args=(conn, addr, auto_accept),
                         daemon=True).start()

    def _serve_incoming(self, conn, addr, auto_accept):
        self._auto_accept = auto_accept
        self.peer_ip = addr[0]
        self._attach(conn)
        self._start_timer(HELLO_TIMEOUT, "No connection request received")
        self._recv_loop()

    def _start_timer(self, seconds, reason, decline=None):
        self._cancel_timer()
        def expire():
            if decline and not self.closed:
                try:
                    self._send(b"D", decline.encode())
                except OSError:
                    pass
            self._close(reason)
        self._timer = threading.Timer(seconds, expire)
        self._timer.daemon = True
        self._timer.start()

    def _cancel_timer(self):
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def accept(self):
        """HOST: accepts the pending request; the key exchange starts."""
        with self._handshake_lock:
            if self.role != "host" or not self.requested or self._decided or self.closed:
                return False
            self._decided = self.accepted = True
        self._cancel_timer()
        self._start_timer(REQUEST_TIMEOUT, "The other device did not send its RSA key")
        try:
            self._send(b"Y", json.dumps({"id": self.identity.id}).encode() if self.identity else b"")
        except OSError as exc:
            self._close(f"Connection lost ({exc})")
            return False
        self.on_system("Request accepted. Waiting for the peer's RSA public key...")
        return True

    def decline(self, reason="declined"):
        """HOST: refuses the request (reason: declined | busy) and closes the connection."""
        with self._handshake_lock:
            if self._decided or self.closed:
                return
            self._decided = True
        try:
            self._send(b"D", reason.encode())
        except OSError:
            pass
        self._close("Request declined" if reason == "declined" else f"Request refused ({reason})")

    def _join_thread(self, ip, port):
        try:
            conn = socket.create_connection((ip, port), timeout=10)
        except OSError as exc:
            self._close(f"Could not connect to {ip}:{port} ({exc})")
            return
        self.peer_ip = ip
        self._attach(conn)
        try:
            request = {"v": 3, "name": self.name}
            if self.identity is not None:
                request["id"] = self.identity.id
            self._send(b"R", json.dumps(request, ensure_ascii=False).encode())
        except OSError as exc:
            self._close(f"Connection lost ({exc})")
            return
        self.on_system(f"Connected to {ip}:{port}. Waiting for the other device to accept...")
        self._start_timer(REQUEST_TIMEOUT + HELLO_TIMEOUT, "No answer from the other device")
        threading.Thread(target=self._generate_keys, daemon=True).start()
        self._recv_loop()

    def _generate_keys(self):
        """JOIN: RSA key pair, generated while the other user decides."""
        t0 = time.perf_counter()
        self.public_key, self.private_key = generate_rsa_keys(self.rsa_bits)
        took = time.perf_counter() - t0
        if self.closed:
            return
        self.on_fingerprint(fingerprint(self.public_key))
        self.on_wire(f"[RSA] RSA-{self.rsa_bits} key pair generated ({took:.1f} s)")
        with self._handshake_lock:
            self._keys_ready = True
            send_now = self.accepted
        if send_now:
            self._send_public_key()

    def _send_public_key(self):
        n, e = self.public_key
        try:
            self._send(b"P", json.dumps({"n": format(n, "x"), "e": e}).encode())
        except OSError as exc:
            self._close(f"Connection lost ({exc})")
            return
        self.on_system("Sending my RSA public key.")

    def _got_request(self, payload):
        if self.requested:
            raise ValueError("duplicate connection request")
        info = json.loads(payload.decode("utf-8"))
        name = clean_name(info.get("name")) or self.peer_ip or "?"
        claimed = str(info.get("id") or "").lower()
        self.peer_claimed_id = claimed if _is_key_id(claimed) else None
        self.requested = True
        self.peer_name = name
        self.on_system(f"Connection request from {name} ({self.peer_ip}).")
        if self._auto_accept:
            self.accept()
        else:
            self._start_timer(REQUEST_TIMEOUT, "Request expired", decline="timeout")
            self.on_request(name, self.peer_ip)

    def _got_accept(self, payload=b""):
        if payload:
            try:
                claimed = str(json.loads(payload.decode("utf-8")).get("id") or "").lower()
            except (ValueError, AttributeError):
                claimed = ""
            self.peer_claimed_id = claimed if _is_key_id(claimed) else None
        with self._handshake_lock:
            if self.accepted:
                return
            self.accepted = True
            send_now = self._keys_ready
        self._start_timer(REQUEST_TIMEOUT, "Key exchange timed out")
        self.on_system("Request accepted." + ("" if send_now else
                       f" Finishing the RSA-{self.rsa_bits} key pair..."))
        if send_now:
            self._send_public_key()

    def _got_decline(self, payload):
        reason = payload.decode("utf-8", errors="replace")[:20]
        texts = {"declined": "The other device declined the connection",
                 "busy": "The other device is busy in another conversation",
                 "timeout": "The other device did not answer in time"}
        self._close(texts.get(reason, f"Connection refused ({reason})"))

    def _attach(self, conn):
        conn.settimeout(None)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = conn

    # ---------------------------------------------------------- framing
    def _send(self, ftype, payload=b""):
        with self._send_lock:
            self.sock.sendall(ftype + struct.pack(">I", len(payload)) + payload)

    def _read_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("the other device disconnected")
            buf += chunk
        return bytes(buf)

    def _read_frame(self):
        header = self._read_exact(5)
        (length,) = struct.unpack(">I", header[1:])
        if length > MAX_FRAME:
            raise ValueError("frame too large")
        return header[:1], self._read_exact(length)

    def _recv_loop(self):
        reason = "Connection closed"
        try:
            while not self.closed:
                ftype, payload = self._read_frame()
                self._handle(ftype, payload)
        except (ConnectionError, OSError) as exc:
            reason = f"Connection closed ({exc})"
        except Exception as exc:                       # malformed data from the peer
            reason = f"Protocol error: {exc}"
        self._close(reason)

    def _handle(self, ftype, payload):
        if self.role == "host" and not self.accepted:
            if ftype == b"R":                  # the only frame allowed before acceptance
                self._got_request(payload)
                return
            raise ValueError("unexpected data before the request was accepted")
        if ftype == b"Y" and self.role == "join":
            self._got_accept(payload)
        elif ftype == b"D" and self.role == "join":
            self._got_decline(payload)
        elif self.role == "join" and not self.accepted:
            raise ValueError("unexpected data before the request was accepted")
        elif (ftype in (b"M", b"I", b"V", b"N", b"A", b"L") and self.peer_claimed_id is not None
              and self.peer_identity is None):
            # The peer announced an identity: its proof (K) is its first frame on the channel.
            raise ValueError("data received before the identity proof")
        elif ftype == b"P" and self.role == "host":
            self._got_public_key(payload)
        elif ftype == b"S" and self.role == "join":
            self._got_session_key(payload)
        elif ftype == b"M":
            self._got_message(payload)
        elif ftype == b"I":
            self._got_image(payload)
        elif ftype == b"V":
            self._got_audio(payload)
        elif ftype == b"N":
            self._got_name(payload)
        elif ftype == b"K":
            self._got_identity(payload)
        elif ftype == b"A" and self.role == "host":
            self.on_system("Peer reported a tampered message.")
            self._upgrade()
        elif ftype == b"L" and self.role == "host" and len(payload) == 1:
            if payload[0] < len(KEY_LEVELS):
                self.choose_level(payload[0])

    # ---------------------------------------------------------- key exchange
    def _got_public_key(self, payload):
        info = json.loads(payload.decode())
        n, e = int(info["n"], 16), int(info["e"])
        if not (1024 <= n.bit_length() <= 8192) or e != RSA_EXPONENT:
            raise ValueError("unacceptable RSA public key")
        self.peer_public = (n, e)
        self.on_fingerprint(fingerprint(self.peer_public))
        self.on_system(f"Received a {n.bit_length()}-bit RSA public key. "
                       f"Compare the fingerprint with the other device!")
        self._distribute_key()

    def _distribute_key(self):
        """HOST: create a fresh AES key of the current level and send it, RSA-wrapped."""
        with self._state_lock:
            key = os.urandom(KEY_LEVELS[self.level])
            self.epoch = (self.epoch + 1) & 0xFFFF
            blob = rsa_encrypt(key, self.peer_public)
            self._store_key(self.epoch, key)
            self._send(b"S", struct.pack(">H", self.epoch) + blob)
            first = not self.ready
            if first:
                self._transcript = self._make_transcript(self.peer_public, blob)
            self.ready = True
        self.on_wire(f"[RSA] sent AES-{self.aes_bits} key wrapped with the peer's public key "
                     f"({len(blob)} bytes): {blob.hex()[:48]}...")
        self.on_level(self.aes_bits)
        if first:
            self._cancel_timer()
            self._send_identity()            # before anything else can be sent
            self.ready_event.set()
            self.on_system("Secure channel ready.")
            self.on_ready()
            self._send_name()

    def _got_session_key(self, payload):
        (epoch,) = struct.unpack(">H", payload[:2])
        blob = payload[2:]
        key = rsa_decrypt(blob, self.private_key)
        if len(key) not in KEY_LEVELS:
            raise ValueError("bad session key length")
        with self._state_lock:
            self._store_key(epoch, key)
            self.epoch = epoch
            self.level = KEY_LEVELS.index(len(key))
            first = not self.ready
            if first:
                self._transcript = self._make_transcript(self.public_key, blob)
            self.ready = True
        self.on_wire(f"[RSA] received AES-{self.aes_bits} key ({len(blob)} bytes wrapped), "
                     f"unwrapped with my private key")
        self.on_level(self.aes_bits)
        if first:
            self._cancel_timer()
            self._send_identity()            # before anything else can be sent
            self.ready_event.set()
            self.on_system("Secure channel ready.")
            self.on_ready()
            self._send_name()

    def _store_key(self, epoch, key):
        self.keys[epoch] = key
        for old in [e for e in self.keys if ((epoch - e) & 0xFFFF) > 1]:
            del self.keys[old]               # only the current and previous key are kept

    # ---------------------------------------------------------- level changes
    def choose_level(self, index):
        """Pick AES-128/192/256 (0/1/2). The HOST performs the rekey."""
        if not self.ready:
            return
        if self.role == "host":
            with self._state_lock:
                self.level = index
            self.on_system(f">> Algorithm set to AES-{self.aes_bits}: new key sent via RSA")
            self._distribute_key()
        else:
            self._send(b"L", bytes([index]))
            self.on_wire(f"[NET] asked the host to switch to AES-{KEY_LEVELS[index] * 8}")

    def _upgrade(self):
        with self._state_lock:
            if self.level < len(KEY_LEVELS) - 1:
                self.level += 1
                self.on_system(f">> Attack response: upgrading to AES-{self.aes_bits} "
                               f"with a brand-new key")
            else:
                self.on_system(">> Already at AES-256 (maximum): refreshing the key only")
        self._distribute_key()

    # ---------------------------------------------------------- messages
    def send_message(self, text):
        if not self.ready or self.closed:
            raise RuntimeError("secure channel is not ready")
        data = text.encode("utf-8")
        with self._state_lock:               # keeps "key change" and "message" in order
            key, epoch = self.keys[self.epoch], self.epoch
            t0 = time.perf_counter()
            packet = seal(data, key)
            ms = (time.perf_counter() - t0) * 1000
            self._send(b"M", struct.pack(">H", epoch) + packet)
        bits = len(key) * 8
        self.on_chat(text, True)
        self.on_wire(f"[AES-{bits}] sent: {packet.hex()[:64]}...")
        self.on_timing("encrypt", bits, ms, len(data))

    def _got_message(self, payload):
        (epoch,) = struct.unpack(">H", payload[:2])
        packet = payload[2:]
        with self._state_lock:
            key = self.keys.get(epoch)
        if key is None:
            self.on_system("Ignored a message made with an unknown or expired key.")
            return
        bits = len(key) * 8
        self.on_wire(f"[AES-{bits}] received: {packet.hex()[:64]}...")
        try:
            t0 = time.perf_counter()
            data = open_sealed(packet, key)
            ms = (time.perf_counter() - t0) * 1000
            text = data.decode("utf-8")
        except TamperError:
            self.on_system("!! Tampered message detected (HMAC mismatch)")
            self._tamper_detected()
            return
        except ValueError:
            self.on_system("Could not decrypt a message (bad padding or encoding).")
            return
        self.on_chat(text, False)
        self.on_timing("decrypt", bits, ms, len(data))

    # ---------------------------------------------------------- device identity
    @staticmethod
    def _make_transcript(session_public, first_blob):
        """This session's key exchange: JOIN's one-time RSA key and the first wrapped
        AES key (fresh randomness from both sides). Both devices compute the same."""
        n, e = session_public
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big") + e.to_bytes(4, "big")
        return hashlib.sha256(_PROOF_LABEL + hashlib.sha256(raw).digest()
                              + hashlib.sha256(first_blob).digest()).digest()

    def _send_identity(self):
        if self.peer_claimed_id is not None:
            # A claim was made: it must be proven, or the connection ends.
            self._identity_timer = threading.Timer(
                IDENTITY_TIMEOUT, self._close, args=("Identity check failed (no proof received)",))
            self._identity_timer.daemon = True
            self._identity_timer.start()
        if self.identity is None:
            return
        my_role = b"H" if self.role == "host" else b"J"
        n, e = self.identity.public_key
        proof = json.dumps({"n": format(n, "x"), "e": e,
                            "sig": self.identity.sign(self._transcript + my_role).hex()}).encode()
        with self._state_lock:
            key, epoch = self.keys[self.epoch], self.epoch
            self._send(b"K", struct.pack(">H", epoch) + seal(proof, key))
        self.on_wire(f"[ID] sent my identity proof (key {self.identity.id[:16]}...)")

    def _got_identity(self, payload):
        if self.peer_identity is not None or self._transcript is None:
            raise ValueError("unexpected identity proof")
        (epoch,) = struct.unpack(">H", payload[:2])
        with self._state_lock:
            key = self.keys.get(epoch)
        if key is None:
            raise ValueError("identity proof made with an unknown key")
        try:
            info = json.loads(open_sealed(payload[2:], key).decode("utf-8"))
            n, e = int(info["n"], 16), int(info["e"])
            sig = bytes.fromhex(info["sig"])
        except TamperError:
            self.on_system("!! Tampered identity proof detected (HMAC mismatch)")
            self._close("Identity check failed (tampered proof)")
            return
        except (ValueError, KeyError, TypeError):
            self._close("Identity check failed (malformed proof)")
            return
        peer_role = b"J" if self.role == "host" else b"H"
        problem = None
        if not (2048 <= n.bit_length() <= 8192) or e != RSA_EXPONENT:
            problem = "unacceptable identity key"
        elif self.peer_claimed_id is not None and key_id((n, e)) != self.peer_claimed_id:
            problem = "the proven key is not the one announced"
        elif not rsa_verify(self._transcript + peer_role, sig, (n, e)):
            problem = "invalid signature"
        if problem:
            self.on_system(f"!! Identity check failed: {problem}. Connection closed.")
            self._close(f"Identity check failed ({problem})")
            return
        if self._identity_timer is not None:
            self._identity_timer.cancel()
            self._identity_timer = None
        self.peer_identity_key = (n, e)
        self.peer_identity = key_id((n, e))
        if self.identity is not None:
            self.safety = safety_number(self.identity.id, self.peer_identity)
        self.on_wire(f"[ID] identity proven: key {self.peer_identity[:16]}...")
        self.on_system("Identity of the other device verified (signed with its identity key).")
        self.on_identity(self.peer_identity, self.safety)

    def _send_name(self):
        """Sends my display name, encrypted like a chat message."""
        with self._state_lock:
            key, epoch = self.keys[self.epoch], self.epoch
            self._send(b"N", struct.pack(">H", epoch) + seal(self.name.encode("utf-8"), key))

    def _got_name(self, payload):
        (epoch,) = struct.unpack(">H", payload[:2])
        with self._state_lock:
            key = self.keys.get(epoch)
        if key is None:
            return
        try:
            name = clean_name(open_sealed(payload[2:], key).decode("utf-8"))
        except TamperError:
            self.on_system("!! Tampered name packet detected (HMAC mismatch)")
            self._tamper_detected()
            return
        except ValueError:
            return
        if name:
            self.peer_name = name
            self.on_peer_name(name)

    def _sanitize_name(self, filename, default_name):
        clean = os.path.basename(filename) or default_name
        raw = clean.encode("utf-8", errors="replace")[:255]
        return raw, raw.decode("utf-8", errors="replace")

    def _send_media_packet(self, ftype, kind, filename, default_name, raw_bytes, max_bytes, extra_header=b""):
        if not self.ready or self.closed:
            raise RuntimeError("secure channel is not ready")
        if not raw_bytes:
            raise ValueError(f"{kind} is empty")
        if len(raw_bytes) > max_bytes:
            raise ValueError(f"{kind} too large (max {max_bytes // (1024 * 1024)} MB)")
        name_bytes, clean_name = self._sanitize_name(filename, default_name)
        inner = struct.pack(">H", len(name_bytes)) + name_bytes + extra_header + raw_bytes
        with self._state_lock:
            key, epoch = self.keys[self.epoch], self.epoch
            t0 = time.perf_counter()
            packet = seal(inner, key)
            ms = (time.perf_counter() - t0) * 1000
            self._send(ftype, struct.pack(">H", epoch) + packet)
        bits = len(key) * 8
        self.on_wire(
            f"[AES-{bits}] sent {kind} {clean_name} ({len(raw_bytes)} B): {packet.hex()[:48]}..."
        )
        self.on_timing("encrypt", bits, ms, len(raw_bytes))
        return clean_name

    def _open_media_packet(self, payload, kind, default_name, extra_len=0):
        (epoch,) = struct.unpack(">H", payload[:2])
        packet = payload[2:]
        with self._state_lock:
            key = self.keys.get(epoch)
        if key is None:
            self.on_system(f"Ignored a {kind} made with an unknown or expired key.")
            return None
        bits = len(key) * 8
        self.on_wire(f"[AES-{bits}] received {kind} packet ({len(packet)} B): {packet.hex()[:48]}...")
        try:
            t0 = time.perf_counter()
            inner = open_sealed(packet, key)
            ms = (time.perf_counter() - t0) * 1000
            if len(inner) < 2:
                raise ValueError(f"corrupted {kind} header")
            (name_len,) = struct.unpack(">H", inner[:2])
            body_start = 2 + name_len + extra_len
            if body_start > len(inner):
                raise ValueError(f"corrupted {kind} header")
            filename = inner[2:2 + name_len].decode("utf-8", errors="replace") or default_name
            extra = inner[2 + name_len:body_start]
            raw_bytes = inner[body_start:]
        except TamperError:
            self.on_system(f"!! Tampered {kind} detected (HMAC mismatch)")
            self._tamper_detected()
            return None
        except ValueError:
            self.on_system(f"Could not decrypt a {kind} (bad padding or encoding).")
            return None
        return bits, ms, filename, extra, raw_bytes

    def send_image(self, image_bytes, filename="image.png"):
        clean_name = self._send_media_packet(
            b"I", "image", filename, "image.png", image_bytes, MAX_IMAGE_BYTES
        )
        self.on_image(image_bytes, clean_name, True)

    def _got_image(self, payload):
        opened = self._open_media_packet(payload, "image", "image")
        if opened is None:
            return
        bits, ms, filename, _, image_bytes = opened
        if self.on_image is _NOOP:
            self.on_system(f"Image received: {filename} ({len(image_bytes)} B)")
        else:
            self.on_image(image_bytes, filename, False)
        self.on_timing("decrypt", bits, ms, len(image_bytes))

    def send_audio(self, audio_bytes, filename="voice.m4a", duration_ms=0):
        dur = max(0, int(duration_ms))
        clean_name = self._send_media_packet(
            b"V", "audio", filename, "voice.m4a", audio_bytes, MAX_AUDIO_BYTES,
            extra_header=struct.pack(">I", dur),
        )
        self.on_audio(audio_bytes, clean_name, dur, True)

    def _got_audio(self, payload):
        opened = self._open_media_packet(payload, "audio", "voice.m4a", extra_len=4)
        if opened is None:
            return
        bits, ms, filename, extra, audio_bytes = opened
        (duration_ms,) = struct.unpack(">I", extra)
        if self.on_audio is _NOOP:
            self.on_system(f"Audio received: {filename} ({len(audio_bytes)} B)")
        else:
            self.on_audio(audio_bytes, filename, duration_ms, False)
        self.on_timing("decrypt", bits, ms, len(audio_bytes))

    def _tamper_detected(self):
        if self.role == "host":
            self._upgrade()
        else:
            self._send(b"A")
            self.on_wire("[NET] alert sent to the host")

    def simulate_attack(self):
        """Sends a message with one bit flipped, as if an attacker had altered it in transit."""
        if not self.ready or self.closed:
            raise RuntimeError("secure channel is not ready")
        with self._state_lock:
            packet = bytearray(seal(b"attack test", self.keys[self.epoch]))
            packet[20] ^= 0x01
            self._send(b"M", struct.pack(">H", self.epoch) + bytes(packet))
        self.on_wire("[ATTACKER] flipped 1 bit of a packet in transit")
        self.on_wire(f"[ATTACKER] forwarded: {bytes(packet).hex()[:64]}...")

    # ---------------------------------------------------------- closing
    def close(self):
        self._close("Disconnected")

    def _close(self, reason):
        with self._close_lock:
            if self.closed:
                return
            self.closed = True
        self._cancel_timer()
        if self._identity_timer is not None:
            self._identity_timer.cancel()
        self._stop_discovery()
        for s in (self.sock, self._server):
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass
        self.closed_event.set()
        self.on_closed(reason)
