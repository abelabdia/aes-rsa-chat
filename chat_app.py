"""
chat_app.py - Desktop secure messenger (Tkinter). One side per device.

  Host:  python chat_app.py   -> choose "Host", press Start, give the shown IP to the other device
  Join:  python chat_app.py   -> choose "Join", type the host's IP, press Start

For Android use chat_cli.py inside Termux (see the instructions).
Needs crypto_lib.py and secure_node.py in the same folder.
"""
import queue, platform, threading
import tkinter as tk
from tkinter import ttk
from secure_node import (SecureNode, KEY_LEVELS, DEFAULT_PORT, local_ips,
                         benchmark_aes, benchmark_rsa)

BG, PANEL, FG, MUTED = "#1e1f26", "#2a2c36", "#e8e8ee", "#9aa0b4"


# ====================================================================== benchmark window
class BenchWindow(tk.Toplevel):
    """Compares CBC encrypt/decrypt time for AES-128/192/256 (and optionally RSA)."""
    SIZES = {"256 B": 256, "1 KB": 1024, "4 KB": 4096}
    ROUNDS = {128: 10, 192: 12, 256: 14}

    def __init__(self, app):
        super().__init__(app.root)
        self.app = app
        self.title("Encryption / decryption time comparison")
        self.configure(bg=BG)
        self.geometry("640x680")
        self.results = None
        self.done = threading.Event()

        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", padx=12, pady=(10, 2))
        tk.Label(bar, text="Data size:", bg=BG, fg=FG).pack(side="left")
        self.size_var = tk.StringVar(value="1 KB")
        ttk.Combobox(bar, textvariable=self.size_var, values=list(self.SIZES),
                     state="readonly", width=7).pack(side="left", padx=6)
        self.rsa_var = tk.BooleanVar(value=False)
        tk.Checkbutton(bar, text="Include RSA (makes a temporary key)", variable=self.rsa_var,
                       bg=BG, fg=FG, selectcolor=PANEL, activebackground=BG,
                       activeforeground=FG).pack(side="left", padx=8)
        self.run_btn = ttk.Button(bar, text="Run benchmark", command=self.run)
        self.run_btn.pack(side="left", padx=6)
        self.info = tk.StringVar(value="Press 'Run benchmark'.")
        tk.Label(self, textvariable=self.info, bg=BG, fg=MUTED).pack(anchor="w", padx=14)

        self.canvas = tk.Canvas(self, width=610, height=270, bg="#14151a", highlightthickness=0)
        self.canvas.pack(padx=12, pady=6)
        self.report = tk.Text(self, height=13, bg="#14151a", fg=FG, relief="flat",
                              font=("Consolas", 10), state="disabled")
        self.report.pack(fill="both", expand=True, padx=12, pady=10)

    def run(self):
        self.run_btn.config(state="disabled")
        self.info.set("Running (RSA key generation can take a while)...")
        self.done.clear()
        n = self.SIZES[self.size_var.get()]
        rsa_bits = int(self.app.rsa_box.get()) if self.rsa_var.get() else None
        threading.Thread(target=self._work, args=(n, rsa_bits), daemon=True).start()
        self.after(150, self._poll)

    def _work(self, n, rsa_bits):             # background thread: no Tk calls here
        aes = benchmark_aes(n)
        rsa = benchmark_rsa(rsa_bits) if rsa_bits else None
        self.results = (n, aes, rsa_bits, rsa)
        self.done.set()

    def _poll(self):
        if not self.done.is_set():
            return self.after(150, self._poll)
        n, aes, rsa_bits, rsa = self.results
        self.draw(aes)
        self.write(n, aes, rsa_bits, rsa)
        self.run_btn.config(state="normal")
        self.info.set("Done.")

    def draw(self, aes):
        c = self.canvas
        c.delete("all")
        W, base, top, bw = 610, 225, 40, 52
        peak = max(max(pair) for pair in aes.values())
        group = W / len(aes)
        for i, (bits, (enc, dec)) in enumerate(aes.items()):
            cx = group * i + group / 2
            for j, (val, col) in enumerate(((enc, "#5aa9ff"), (dec, "#ffb347"))):
                x0 = cx - bw + j * bw
                h = max(2, val / peak * (base - top))
                c.create_rectangle(x0 + 4, base - h, x0 + bw - 4, base, fill=col, width=0)
                c.create_text(x0 + bw / 2, base - h - 9, text=f"{val:.1f}",
                              fill=FG, font=("Helvetica", 9))
            c.create_text(cx, base + 16, text=f"AES-{bits}", fill=FG,
                          font=("Helvetica", 11, "bold"))
        c.create_rectangle(20, 10, 32, 22, fill="#5aa9ff", width=0)
        c.create_text(38, 16, text="encrypt (ms)", anchor="w", fill=FG)
        c.create_rectangle(140, 10, 152, 22, fill="#ffb347", width=0)
        c.create_text(158, 16, text="decrypt (ms)", anchor="w", fill=FG)

    def write(self, n, aes, rsa_bits, rsa):
        base_e, base_d = aes[128]
        lines = [f"Device: {platform.system()} {platform.machine()}  |  "
                 f"AES-CBC on {n} bytes (best of 3, pure Python)", "",
                 f"{'':9}{'rounds':>7}{'encrypt':>12}{'decrypt':>12}{'enc x':>8}{'dec x':>8}"]
        for bits, (e, d) in aes.items():
            lines.append(f"AES-{bits:<5}{self.ROUNDS[bits]:>7}{e:>9.2f} ms{d:>9.2f} ms"
                         f"{e / base_e:>8.2f}{d / base_d:>8.2f}")
        lines.append("")
        if rsa:
            lines.append(f"RSA-{rsa_bits}: key generation {rsa[0]:.0f} ms (one run, varies a lot),")
            lines.append(f"          encrypt {rsa[1]:.2f} ms, decrypt {rsa[2]:.2f} ms (one AES key)")
        else:
            lines.append("RSA test skipped (tick the box to include it).")
        lines += ["",
                  "AES-128/192/256 run 10/12/14 rounds, so cost trends toward 1.0 : 1.2 : 1.4.",
                  "Run the same benchmark on the phone (/bench in chat_cli.py) to compare devices."]
        self.report.config(state="normal")
        self.report.delete("1.0", "end")
        self.report.insert("end", "\n".join(lines))
        self.report.config(state="disabled")


# ====================================================================== main window
class App:
    def __init__(self, root):
        self.root = root
        self.node = None
        self.q = queue.Queue()
        self.timing = {}
        root.title("Secure Messenger: RSA key exchange + AES (network)")
        root.configure(bg=BG)
        root.geometry("900x780")

        # ---- connection bar
        conn = tk.Frame(root, bg=BG)
        conn.pack(fill="x", padx=12, pady=(12, 2))
        self.mode = tk.StringVar(value="host")
        self.conn_widgets = []
        for text, val in (("Host", "host"), ("Join", "join")):
            rb = tk.Radiobutton(conn, text=text, variable=self.mode, value=val,
                                command=self._mode_changed, bg=BG, fg=FG, selectcolor=PANEL,
                                activebackground=BG, activeforeground=FG)
            rb.pack(side="left", padx=(0, 6))
            self.conn_widgets.append(rb)
        tk.Label(conn, text="IP:", bg=BG, fg=FG).pack(side="left", padx=(8, 2))
        self.ip_entry = tk.Entry(conn, width=16, bg="#3a3d4a", fg=FG, relief="flat",
                                 insertbackground=FG, disabledbackground="#2a2c36")
        self.ip_entry.pack(side="left", ipady=3)
        tk.Label(conn, text="Port:", bg=BG, fg=FG).pack(side="left", padx=(8, 2))
        self.port_entry = tk.Entry(conn, width=6, bg="#3a3d4a", fg=FG, relief="flat",
                                   insertbackground=FG, disabledbackground="#2a2c36")
        self.port_entry.insert(0, str(DEFAULT_PORT))
        self.port_entry.pack(side="left", ipady=3)
        tk.Label(conn, text="RSA bits:", bg=BG, fg=FG).pack(side="left", padx=(8, 2))
        self.rsa_box = ttk.Combobox(conn, values=["1024", "2048", "3072"], width=6,
                                    state="readonly")
        self.rsa_box.set("2048")
        self.rsa_box.pack(side="left")
        self.start_btn = ttk.Button(conn, text="Start", command=self.toggle_connection)
        self.start_btn.pack(side="left", padx=10)
        self.conn_widgets += [self.ip_entry, self.port_entry]

        self.status = tk.StringVar(value="Choose Host (wait for the other device) or Join.")
        tk.Label(root, textvariable=self.status, bg=BG, fg=MUTED, anchor="w",
                 wraplength=860, justify="left").pack(fill="x", padx=14)

        # ---- level + fingerprint
        info = tk.Frame(root, bg=BG)
        info.pack(fill="x", padx=12, pady=(8, 2))
        self.level_var = tk.StringVar(value="AES: --")
        tk.Label(info, textvariable=self.level_var, font=("Helvetica", 18, "bold"),
                 bg=BG, fg="#5fd38d").pack(side="left")
        self.fp_var = tk.StringVar(value="RSA fingerprint: --")
        tk.Label(info, textvariable=self.fp_var, bg=BG, fg="#ffd479",
                 font=("Consolas", 10)).pack(side="right")

        # ---- tools
        tools = tk.Frame(root, bg=BG)
        tools.pack(fill="x", padx=12, pady=(0, 4))
        tk.Label(tools, text="Algorithm:", bg=BG, fg=FG).pack(side="left")
        self.algo_var = tk.StringVar(value="AES-128")
        self.algo_box = ttk.Combobox(tools, textvariable=self.algo_var, width=9, state="disabled",
                                     values=[f"AES-{b * 8}" for b in KEY_LEVELS])
        self.algo_box.pack(side="left", padx=6)
        self.algo_box.bind("<<ComboboxSelected>>", self.choose_algo)
        ttk.Button(tools, text="Benchmark", command=lambda: BenchWindow(self)).pack(side="left", padx=6)
        self.timing_var = tk.StringVar(value="Timing: --")
        tk.Label(tools, textvariable=self.timing_var, bg=BG, fg="#7ab8ff").pack(side="right")

        # ---- chat
        self.chat = self._text(root, 12)
        self.chat.pack(fill="both", expand=True, padx=12, pady=(4, 0))
        row = tk.Frame(root, bg=BG)
        row.pack(fill="x", padx=12, pady=8)
        self.entry = tk.Entry(row, bg="#3a3d4a", fg=FG, insertbackground=FG, relief="flat",
                              state="disabled", disabledbackground="#2a2c36")
        self.entry.pack(side="left", fill="x", expand=True, ipady=6)
        self.entry.bind("<Return>", lambda e: self.send())
        self.send_btn = ttk.Button(row, text="Send", command=self.send, state="disabled")
        self.send_btn.pack(side="left", padx=(6, 0))

        # ---- wire + attack
        head = tk.Frame(root, bg=BG)
        head.pack(fill="x", padx=12)
        tk.Label(head, text="What an eavesdropper sees on the network / system events",
                 bg=BG, fg=MUTED).pack(side="left")
        self.attack_btn = tk.Button(head, text="Simulate attack", bg="#d64545", fg="white",
                                    relief="flat", padx=14, pady=4, state="disabled",
                                    command=self.attack)
        self.attack_btn.pack(side="right")
        self.wire = self._text(root, 9)
        self.wire.pack(fill="both", expand=True, padx=12, pady=(4, 12))

        for log in (self.chat, self.wire):
            log.tag_config("sys", foreground="#ffb347")
            log.tag_config("atk", foreground="#ff6b6b")
            log.tag_config("rsa", foreground="#7ab8ff")
            log.tag_config("me", foreground="#5fd38d")

        # node callbacks run on the network thread: they only drop events in the queue
        self.callbacks = {name: (lambda *a, _n=name: self.q.put((_n, a)))
                          for name in SecureNode.EVENTS}
        self._mode_changed()
        self.root.after(100, self._drain)
        root.protocol("WM_DELETE_WINDOW", self._quit)

    # ---------------------------------------------------------------- helpers
    def _text(self, parent, height):
        return tk.Text(parent, height=height, bg="#14151a", fg=FG, relief="flat",
                       wrap="word", state="disabled", font=("Consolas", 10))

    def _append(self, widget, text, tag=None):
        widget.config(state="normal")
        widget.insert("end", text + "\n", tag)
        widget.see("end")
        widget.config(state="disabled")

    def _mode_changed(self):
        self.ip_entry.config(state="normal" if self.mode.get() == "join" else "disabled")

    def _drain(self):
        try:
            while True:
                name, args = self.q.get_nowait()
                getattr(self, "h_" + name)(*args)
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _set_chat_controls(self, enabled):
        state = "normal" if enabled else "disabled"
        self.entry.config(state=state)
        self.send_btn.config(state=state)
        self.attack_btn.config(state=state)
        self.algo_box.config(state="readonly" if enabled else "disabled")

    # ---------------------------------------------------------------- user actions
    def toggle_connection(self):
        if self.node:
            self.node.close()                       # on_closed resets the interface
            return
        try:
            port = int(self.port_entry.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            self.status.set("Invalid port number.")
            return
        node = SecureNode(self.mode.get(), int(self.rsa_box.get()), **self.callbacks)
        try:
            if self.mode.get() == "host":
                node.start_host(port)
                self.status.set(f"Waiting for the other device. On it, join with IP "
                                f"{' or '.join(local_ips())} and port {port}.")
            else:
                ip = self.ip_entry.get().strip()
                if not ip:
                    self.status.set("Type the host's IP address first.")
                    return
                node.start_join(ip, port)
                self.status.set(f"Connecting to {ip}:{port} ...")
        except OSError as exc:
            self.status.set(f"Cannot start: {exc}")
            return
        self.node = node
        self.start_btn.config(text="Disconnect")
        for w in self.conn_widgets:
            w.config(state="disabled")
        self.rsa_box.config(state="disabled")

    def send(self):
        text = self.entry.get().strip()
        if not text or not self.node:
            return
        self.entry.delete(0, "end")
        try:
            self.node.send_message(text)
        except (OSError, RuntimeError) as exc:
            self._append(self.chat, f"Could not send: {exc}", "sys")

    def attack(self):
        try:
            self.node.simulate_attack()
        except (OSError, RuntimeError) as exc:
            self._append(self.chat, f"Could not attack: {exc}", "sys")

    def choose_algo(self, _event=None):
        if self.node:
            self.node.choose_level(self.algo_box.current())

    def _quit(self):
        if self.node:
            self.node.close()
        self.root.destroy()

    # ---------------------------------------------------------------- node events (main thread)
    def h_on_chat(self, text, mine):
        self._append(self.chat, f"{'You' if mine else 'Peer'}: {text}", "me" if mine else None)

    def h_on_wire(self, text):
        tag = "atk" if "ATTACKER" in text else "rsa" if text.startswith(("[RSA]", "[NET]")) else None
        self._append(self.wire, text, tag)

    def h_on_system(self, text):
        self._append(self.chat, text, "sys")
        self._append(self.wire, text, "sys")

    def h_on_level(self, bits):
        self.level_var.set(f"AES-{bits}")
        self.algo_var.set(f"AES-{bits}")

    def h_on_timing(self, kind, bits, ms, nbytes):
        self.timing[kind] = f"{kind} {ms:.2f} ms"
        self.timing_var.set(f"Last message (AES-{bits}, {nbytes} B): " + "  |  ".join(
            self.timing[k] for k in ("encrypt", "decrypt") if k in self.timing))
        self._append(self.wire, f"[time] AES-{bits}: {kind} {ms:.2f} ms ({nbytes} B)", "rsa")

    def h_on_fingerprint(self, fp):
        self.fp_var.set(f"RSA fingerprint: {fp}  (must match on both devices)")

    def h_on_ready(self):
        self.status.set("Secure channel established. The AES key was sent with RSA-OAEP.")
        self._set_chat_controls(True)
        self.entry.focus_set()

    def h_on_closed(self, reason):
        self.node = None
        self.status.set(reason)
        self.start_btn.config(text="Start")
        for w in self.conn_widgets:
            w.config(state="normal")
        self.rsa_box.config(state="readonly")
        self._mode_changed()
        self._set_chat_controls(False)
        self._append(self.chat, f"-- {reason}", "sys")


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
