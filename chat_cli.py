"""
chat_cli.py - terminal secure messenger (works in Termux on Android, and on any PC).

  python chat_cli.py join 192.168.1.20            connect to a host
  python chat_cli.py join 192.168.1.20 --rsa-bits 1024   faster key generation on slow phones
  python chat_cli.py host                         wait for the other device

Type a message and press Enter. Commands:
  /level 128|192|256   switch the AES size       /attack   simulate a tampering attack
  /bench [rsa]         timing comparison         /info     show current state
  /quit                leave                     /help     this list

Needs crypto_lib.py and secure_node.py in the same folder.
"""
import argparse, platform, sys, threading

from secure_node import (SecureNode, DEFAULT_PORT, KEY_LEVELS, local_ips,
                         benchmark_aes, benchmark_rsa)

PROMPT = "> "
_print_lock = threading.Lock()


def out(text=""):
    """Print a line without wrecking the half-typed input line."""
    with _print_lock:
        sys.stdout.write("\r\033[K" + text + "\n" + PROMPT)
        sys.stdout.flush()


def show_bench(size=1024, include_rsa=False, rsa_bits=2048):
    out(f"Benchmark on {platform.system()} {platform.machine()} ({size} bytes, best of 3)...")
    aes = benchmark_aes(size)
    base_e, base_d = aes[128]
    lines = [f"{'':9}{'encrypt':>12}{'decrypt':>12}{'enc x':>8}{'dec x':>8}"]
    for bits, (e, d) in aes.items():
        lines.append(f"AES-{bits:<5}{e:>9.2f} ms{d:>9.2f} ms{e / base_e:>8.2f}{d / base_d:>8.2f}")
    if include_rsa:
        out(f"Generating a temporary RSA-{rsa_bits} key for the RSA test...")
        kg, enc, dec = benchmark_rsa(rsa_bits)
        lines.append(f"RSA-{rsa_bits}: keygen {kg:.0f} ms, encrypt {enc:.2f} ms, decrypt {dec:.2f} ms")
    out("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="Secure chat (RSA key exchange + AES)")
    sub = ap.add_subparsers(dest="mode", required=True)
    h = sub.add_parser("host", help="wait for the other device")
    h.add_argument("--port", type=int, default=DEFAULT_PORT)
    j = sub.add_parser("join", help="connect to a host")
    j.add_argument("ip")
    j.add_argument("--port", type=int, default=DEFAULT_PORT)
    j.add_argument("--rsa-bits", type=int, default=2048, choices=[1024, 2048, 3072])
    args = ap.parse_args()

    done = threading.Event()
    node = None

    def on_closed(reason):
        out(f"-- {reason}")
        done.set()

    node = SecureNode(
        args.mode, getattr(args, "rsa_bits", 2048),
        on_chat=lambda text, mine: out(("You:  " if mine else "Peer: ") + text),
        on_wire=lambda t: out("   " + t),
        on_system=lambda t: out("** " + t),
        on_level=lambda bits: out(f"** Current algorithm: AES-{bits}"),
        on_timing=lambda kind, bits, ms, n: out(f"   [time] AES-{bits} {kind}: {ms:.2f} ms ({n} B)"),
        on_fingerprint=lambda fp: out(f"** RSA fingerprint: {fp}   (must match on both devices)"),
        on_closed=on_closed,
    )
    try:
        if args.mode == "host":
            node.start_host(args.port)
            print(f"Waiting for the other device. On it use IP {' or '.join(local_ips())}, "
                  f"port {args.port}.")
        else:
            node.start_join(args.ip, args.port)
            print(f"Connecting to {args.ip}:{args.port} ...")
    except OSError as exc:
        sys.exit(f"Cannot start: {exc}")

    sys.stdout.write(PROMPT)
    sys.stdout.flush()
    try:
        while not done.is_set():
            line = sys.stdin.readline()
            if line == "":                       # Ctrl-D / end of input
                break
            line = line.strip()
            if not line:
                out()
                continue
            if line.startswith("/"):
                cmd, *rest = line.split()
                try:
                    if cmd == "/quit":
                        break
                    elif cmd == "/help":
                        out(__doc__)
                    elif cmd == "/attack":
                        node.simulate_attack()
                    elif cmd == "/level":
                        bits = int(rest[0])
                        node.choose_level(KEY_LEVELS.index(bits // 8))
                    elif cmd == "/bench":
                        show_bench(include_rsa=("rsa" in rest),
                                   rsa_bits=getattr(args, "rsa_bits", 2048))
                    elif cmd == "/info":
                        out(f"role={node.role} ready={node.ready} AES-{node.aes_bits} "
                            f"epoch={node.epoch}")
                    else:
                        out("Unknown command. Type /help")
                except (IndexError, ValueError):
                    out("Usage: /level 128|192|256")
                except (OSError, RuntimeError) as exc:
                    out(f"Error: {exc}")
            else:
                try:
                    node.send_message(line)
                except (OSError, RuntimeError) as exc:
                    out(f"Could not send: {exc}")
    except KeyboardInterrupt:
        pass
    node.close()
    print()


if __name__ == "__main__":
    main()
