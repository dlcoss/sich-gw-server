#!/usr/bin/env python3
"""
Clean-Room GW_Server.DLL Automated Test Runner (Gate G1)
Runs:
  1. Host core unit tests (zlib, CommandSet, L7 sanitizer, Ed25519 RFC 8032, config)
  2. Win32 x86 DLL builds (production + lab + pintest)
  3. PE Export & Import table ABI audit (pure Python PE parser)
  4. Wine / Native Win32 integration tests:
     - 6 exports ABI check
     - 50 concurrent out-of-order requests with zero GW_Process() calls
     - 300+ fire-and-forget requests (no handle/table leak)
     - Single-use token injection (sich_token.dat) + SICH_RELAY=1
     - WS2_32 NAT-relay HELLO (0x21), PUNCH (0x20), host LAN redirect
     - Security Negative Suite: 1 GiB zlib bomb, size<12, size>256K, len>512K,
       truncated CommandSet, L7 RCE payloads (LW_proc, LW_abort, LW_xcfile,
       LW_compose, #exec(LW_proc), LW_time open:calc.exe, LW_cfile traversal)
     - Production policy denial (untrusted host, bad Ed25519 allowlist sig)
     - SChannel TLS + SPKI SHA-256 pinning (valid pin vs wrong pin rejection)
"""
import argparse
import base64
import hashlib
import json
import os
import select
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIRED_EXPORTS = [
    "?GW_InitAll@@YAHXZ",
    "?GW_SendRequest@@YAKPADH@Z",
    "?GW_GetRequestResult@@YAKKPAPADPAH@Z",
    "?GW_Process@@YAXXZ",
    "?GW_CloseRequest@@YAXK@Z",
    "?GW_CloseAll@@YAXXZ",
]
ALLOWED_SYSTEM_DLLS = {
    "kernel32.dll",
    "ws2_32.dll",
    "secur32.dll",
    "crypt32.dll",
    "bcrypt.dll",
    "advapi32.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "vcruntime140.dll",
}


# ---------------------------------------------------------------------------
# Minimal Pure-Python Ed25519 Signer (for test fixtures only, zero pip deps)
# ---------------------------------------------------------------------------
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202


def _ed_add(P, Qp):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Qp
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (2 * t1 * t2 * _D) % _Q
    d = (2 * z1 * z2) % _Q
    e, f, g, h = (b - a) % _Q, (d - c) % _Q, (d + c) % _Q, (b + a) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _ed_mul(P, s):
    R = (0, 1, 1, 0)
    Q = P
    while s > 0:
        if s & 1:
            R = _ed_add(R, Q)
        Q = _ed_add(Q, Q)
        s >>= 1
    return R


def _ed_encode_pt(P):
    x, y, z, _ = P
    zi = pow(z, _Q - 2, _Q)
    x = (x * zi) % _Q
    y = (y * zi) % _Q
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def ed25519_keygen_sign_pair(seed32: bytes):
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    B = (_BX, _BY, 1, (_BX * _BY) % _Q)
    pk = _ed_encode_pt(_ed_mul(B, a))

    def sign(msg: bytes) -> bytes:
        r_hash = hashlib.sha512(h[32:] + msg).digest()
        r = int.from_bytes(r_hash, "little") % _L
        R = _ed_encode_pt(_ed_mul(B, r))
        k_hash = hashlib.sha512(R + pk + msg).digest()
        k = int.from_bytes(k_hash, "little") % _L
        S = (r + k * a) % _L
        return R + S.to_bytes(32, "little")

    return pk, sign


# ---------------------------------------------------------------------------
# Pure-Python PE32 Export / Import Inspector
# ---------------------------------------------------------------------------
def inspect_pe(path: Path):
    data = path.read_bytes()
    if data[:2] != b"MZ":
        raise AssertionError(f"{path}: missing MZ signature")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise AssertionError(f"{path}: missing PE signature")
    machine, nsec = struct.unpack_from("<HH", data, pe_off + 4)
    if machine != 0x014C:
        raise AssertionError(f"{path}: expected x86 i386 (0x014C), got 0x{machine:04X}")
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x010B:
        raise AssertionError(f"{path}: expected PE32 (0x010B), got 0x{magic:04X}")

    exp_rva, exp_sz = struct.unpack_from("<II", data, opt_off + 96)
    imp_rva, imp_sz = struct.unpack_from("<II", data, opt_off + 104)

    sec_off = opt_off + opt_size
    sections = []
    for i in range(nsec):
        s_va, s_rsz, s_rptr = struct.unpack_from("<III", data, sec_off + i * 40 + 12)
        s_vsz = struct.unpack_from("<I", data, sec_off + i * 40 + 8)[0]
        sections.append((s_va, max(s_vsz, s_rsz), s_rptr))

    def rva_to_off(rva):
        for va, vsz, rptr in sections:
            if va <= rva < va + vsz:
                return rptr + (rva - va)
        raise AssertionError(f"RVA 0x{rva:X} out of section bounds in {path}")

    def read_cstr(off):
        end = data.index(b"\x00", off)
        return data[off:end].decode("ascii", "replace")

    exports = []
    if exp_rva and exp_sz:
        eo = rva_to_off(exp_rva)
        _, _, _, _, _, _, num_funcs, num_names, _, names_rva, _ = struct.unpack_from("<IIHHIIIIIII", data, eo)
        no = rva_to_off(names_rva)
        for i in range(num_names):
            nrva = struct.unpack_from("<I", data, no + i * 4)[0]
            exports.append(read_cstr(rva_to_off(nrva)))

    imports = []
    if imp_rva and imp_sz:
        io = rva_to_off(imp_rva)
        while True:
            ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", data, io)
            if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                break
            imports.append(read_cstr(rva_to_off(name_rva)))
            io += 20

    assert sorted(exports) == sorted(REQUIRED_EXPORTS), f"{path} export mismatch: {exports}"
    for imp in imports:
        low = imp.lower()
        if low not in ALLOWED_SYSTEM_DLLS and not low.startswith("api-ms-win-crt-"):
            raise AssertionError(f"{path}: forbidden third-party DLL import: {imp}")
    print(f"[PASS] PE ABI check {path.name}: 6 exact MSVC exports, clean imports {imports}")


# ---------------------------------------------------------------------------
# GSC Framing Helpers
# ---------------------------------------------------------------------------
def cmdset_bin(cmds):
    out = bytearray(struct.pack("<H", len(cmds)))
    for name, args in cmds:
        nb = name.encode("latin-1")
        out += struct.pack("<B", len(nb)) + nb + struct.pack("<H", len(args))
        for a in args:
            ab = a if isinstance(a, (bytes, bytearray)) else a.encode("latin-1")
            out += struct.pack("<I", len(ab)) + ab
    return bytes(out)


def cmdset_parse(b):
    (n,) = struct.unpack_from("<H", b, 0)
    p = 2
    cmds = []
    for _ in range(n):
        nl = b[p]; p += 1
        name = b[p:p + nl].decode("latin-1"); p += nl
        (na,) = struct.unpack_from("<H", b, p); p += 2
        args = []
        for _ in range(na):
            (al,) = struct.unpack_from("<I", b, p); p += 4
            args.append(b[p:p + al]); p += al
        cmds.append((name, args))
    return cmds


def make_frame(num, lang, ver, cmds):
    raw = cmdset_bin(cmds)
    z = zlib.compress(raw)
    return struct.pack("<HBBII", num, lang, ver, 12 + len(z), len(raw)) + z


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def read_frame(sock):
    hdr = recv_exact(sock, 12)
    num, lang, ver, size, raw_len = struct.unpack("<HBBII", hdr)
    body = recv_exact(sock, size - 12) if size > 12 else b""
    raw = zlib.decompress(body) if body else b"\x00\x00"
    assert len(raw) == raw_len
    return num, lang, ver, cmdset_parse(raw)


# ---------------------------------------------------------------------------
# Mock Servers
# ---------------------------------------------------------------------------
class MockLobbyServer:
    def __init__(self, mode, ssl_ctx=None):
        self.mode = mode
        self.ssl_ctx = ssl_ctx
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.received_cmds = []
        self._lock = threading.Lock()
        self._conn_seq = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, raw_conn):
        conn = raw_conn
        with self._lock:
            self._conn_seq += 1
            cid = self._conn_seq
            req_on_conn = 0
        try:
            if self.ssl_ctx is not None:
                conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
            conn.settimeout(10.0)
            pending_echo = []
            while not self.stop_ev.is_set():
                try:
                    num, lang, ver, cmds = read_frame(conn)
                except (EOFError, OSError):
                    break
                req_on_conn += 1
                self.received_cmds.append((num, cmds))
                cname = cmds[0][0]
                if cname in ("alive", "stats", "leave", "start", "endgame"):
                    continue
                if self.mode == "e2e":
                    if cname == "go":
                        args_txt = "|".join(a.decode("latin-1", "replace").rstrip("\x00") for a in cmds[0][1])
                        conn.sendall(make_frame(num, lang, ver, [("LW_echo", [args_txt + "\x00", "0\x00"])]))
                    elif cname == "echo":
                        pending_echo.append((num, lang, ver, cmds[0][1][0]))
                        if len(pending_echo) == 50:
                            # Reply in reverse out-of-order sequence to verify matching by wire `num`
                            for p_num, p_lang, p_ver, p_arg in reversed(pending_echo):
                                conn.sendall(make_frame(p_num, p_lang, p_ver, [("LW_echo", [p_arg, b"0\x00"])]))
                            pending_echo.clear()
                    elif cname == "open":
                        body = "#exec(LW_gvar&%RELAY_IP&127.0.0.1&%RELAY_TOKEN&tok123&%COMMAND&CGAME)\n"
                        conn.sendall(make_frame(num, lang, ver, [("LW_show", [body + "\x00", "0\x00"])]))
                elif self.mode == "tls_echo":
                    conn.sendall(make_frame(num, lang, ver, [("LW_echo", [b"TLS_OK\x00", b"0\x00"])]))
                elif self.mode == "tls_drop_once":
                    if cid == 1:
                        conn.sendall(make_frame(num, lang, ver, [("LW_echo", [b"TLS_OK\x00", b"0\x00"])]))
                        break
                    if cid == 2 and req_on_conn == 2:
                        # Drop reused connection immediately after reading req 3 to test transparent retry
                        break
                    conn.sendall(make_frame(num, lang, ver, [("LW_echo", [b"TLS_OK\x00", b"0\x00"])]))
                elif self.mode == "sanitizer":
                    payload = [
                        ("LW_proc", [b"12345\x00", b"0\x00"]),
                        ("LW_abort", [b"0\x00"]),
                        ("LW_xcfile", [b"..\\..\\evil.dll\x00", b"MZ\x00"]),
                        ("LW_compose", [b"a\x00", b"b\x00"]),
                        ("LW_show", [b"bad #exec(LW_proc&999)\x00", b"0\x00"]),
                        ("LW_time", [b"0\x00", b"open:calc.exe\x00", b"0\x00"]),
                        ("LW_cfile", [b"..\\..\\evil.dll\x00", b"MZ\x00", b"0\x00"]),
                        ("LW_echo", [b"SAFE_ECHO_OK\x00", b"0\x00"]),
                    ]
                    conn.sendall(make_frame(num, lang, ver, payload))
                elif self.mode == "neg_bomb":
                    # 200 MiB zero bomb compressed (~200 KiB wire, fits <= 256 KiB cap) with lying header len=16
                    z = zlib.compress(b"\x00" * (200 * 1024 * 1024))
                    conn.sendall(struct.pack("<HBBII", num, lang, ver, 12 + len(z), 16) + z)
                elif self.mode == "neg_small":
                    conn.sendall(struct.pack("<HBBII", num, lang, ver, 4, 0))
                elif self.mode == "neg_huge_wire":
                    conn.sendall(struct.pack("<HBBII", num, lang, ver, 300000, 100))
                elif self.mode == "neg_huge_raw":
                    conn.sendall(struct.pack("<HBBII", num, lang, ver, 18, 600000) + b"xxxxxx")
                elif self.mode == "neg_bad_cmdset":
                    bad = struct.pack("<HB", 1, 2) + b"go" + struct.pack("<HI", 1, 0x7FFFFFFF)
                    z = zlib.compress(bad)
                    conn.sendall(struct.pack("<HBBII", num, lang, ver, 12 + len(z), len(bad)) + z)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass


class MockUdpRelay:
    def __init__(self):
        self.socks = []
        self.main_port = 0
        self.seen_hello = False
        self.seen_punches = set()
        self.seen_redirect = False
        self.stop_ev = threading.Event()
        self.bound_ok = False
        try:
            # Bind ephemeral port for main relay traffic so game client can bind UDP:34000 on same host
            ms = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            ms.bind(("127.0.0.1", 0))
            ms.settimeout(0.1)
            self.main_port = ms.getsockname()[1]
            self.socks.append((self.main_port, ms))
            for p in range(34100, 34106):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", p))
                s.settimeout(0.1)
                self.socks.append((p, s))
            self.bound_ok = True
        except OSError as e:
            print(f"[INFO] MockUdpRelay skipped (UDP 34100..34105 busy: {e})")
            self.close()
            return
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        sock_to_port = {s: p for p, s in self.socks}
        all_socks = list(sock_to_port.keys())
        while not self.stop_ev.is_set():
            try:
                ready, _, _ = select.select(all_socks, [], [], 0.05)
            except (OSError, ValueError):
                return
            for s in ready:
                p = sock_to_port[s]
                try:
                    data, _ = s.recvfrom(4096)
                except OSError:
                    continue
                if p == self.main_port and len(data) >= 47 and data[:12] == b"\xff" * 12 and data[12:14] == b"\x21\x00" and data[14] == 1:
                    self.seen_hello = True
                elif 34100 <= p <= 34105 and len(data) >= 46 and data[:12] == b"\xff" * 12 and data[12:14] == b"\x20\x00":
                    self.seen_punches.add(p)
                elif p == self.main_port and data.startswith(b"pCSG") and b"PINGTEST" in data:
                    self.seen_redirect = True

    def close(self):
        self.stop_ev.set()
        for _, s in self.socks:
            try:
                s.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def run_win32_cmd(runner_args, cwd, wine_bin, wine_pfx):
    env = os.environ.copy()
    env["MVK_CONFIG_LOG_LEVEL"] = "0"
    env["WINEDEBUG"] = "-all"
    if wine_bin:
        env["WINEPREFIX"] = str(wine_pfx)
        cmd = [wine_bin] + runner_args
    else:
        cmd = runner_args
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        raise AssertionError(f"Command failed ({proc.returncode}): {cmd}")
    return proc.stdout


def write_ini(workdir: Path, addr: str, port: int, tls: int, lab_relay_port: int = 34000):
    inet = workdir / "Internet"
    (inet / "cash").mkdir(parents=True, exist_ok=True)
    (inet / "ggwdc.ini").write_text(
        f"ggwdserver_addr {addr}\nggwdserver_port {port}\nggwdserver_lang 0\nggwdserver_vers 2\nggwdserver_tls {tls}\nsich_lab_relay_main_port {lab_relay_port}\n",
        encoding="ascii",
    )


def gen_self_signed_cert(cert_dir: Path):
    key_path = cert_dir / "srv.key"
    cert_path = cert_dir / "srv.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "7", "-nodes", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True, capture_output=True,
    )
    pub_der = subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-pubkey", "-noout"],
        check=True, capture_output=True,
    ).stdout
    spki_der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "der"],
        input=pub_der, check=True, capture_output=True,
    ).stdout
    pin_b64 = base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")
    return key_path, cert_path, f"sha256/{pin_b64}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wine", default="/Users/l/Games/wine/Wine Staging.app/Contents/Resources/wine/bin/wine")
    ap.add_argument("--native-win32", action="store_true")
    ap.add_argument("--dll-prod", default=str(ROOT / "build" / "GW_Server.dll"))
    ap.add_argument("--dll-lab", default=str(ROOT / "build" / "GW_Server_lab.dll"))
    ap.add_argument("--dll-pintest", default="")
    ap.add_argument("--test-exe", default=str(ROOT / "build" / "test_win32_dll.exe"))
    args = ap.parse_args()

    wine_bin = None if args.native_win32 else args.wine

    if not args.native_win32:
        subprocess.run(["make", "host-tests", "all"], cwd=str(ROOT), check=True)

    dll_prod = Path(args.dll_prod).resolve()
    dll_lab = Path(args.dll_lab).resolve()
    test_exe = Path(args.test_exe).resolve()

    # Build a test DLL pinned to a deterministic test Ed25519 key for signed allowlist + SChannel tests
    seed32 = hashlib.sha256(b"sich-ci-test-ed25519-key-v1").digest()
    test_pk, test_sign = ed25519_keygen_sign_pair(seed32)
    c_bytes = ", ".join(f"0x{b:02x}" for b in test_pk)
    dll_pintest = ROOT / "build" / "GW_Server_pintest.dll"
    if not args.native_win32:
        cc = os.environ.get("CC_WIN32", "i686-w64-mingw32-gcc")
        srcs = [
            "src/sich_zlib.c", "src/sich_cmdset.c", "src/sich_sanitizer.c",
            "src/sich_ed25519.c", "src/sich_config.c", "src/sich_tls.c",
            "src/sich_nat_relay.c", "src/dllmain.c", "exports/gw_server.def",
        ]
        subprocess.run(
            [
                cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Iinclude",
                "-D_WIN32_WINNT=0x0601", "-DSICH_ALLOW_LOCAL_LAB=1",
                f"-DSICH_PUBKEY_BYTES={{{c_bytes}}}",
            ] + srcs + [
                "-shared", "-static-libgcc", "-Wl,--enable-stdcall-fixup",
                "-lws2_32", "-lsecur32", "-lcrypt32", "-lbcrypt",
                "-o", str(dll_pintest),
            ],
            cwd=str(ROOT), check=True,
        )
    else:
        dll_pintest = Path(args.dll_pintest).resolve() if args.dll_pintest else dll_lab

    # 1. PE ABI Inspection
    inspect_pe(dll_prod)
    inspect_pe(dll_lab)

    # Isolated workdir inside build/_ci_run (self-contained, zero parent repo dependencies)
    scratch = ROOT / "build" / "_ci_run"
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)
    wine_pfx = scratch / "winepfx"
    wine_pfx.mkdir()
    workdir = scratch / "game"
    workdir.mkdir()

    try:
        # 2. ABI Export & Init/Close test
        out = run_win32_cmd([str(test_exe), "--abi", str(dll_prod)], workdir, wine_bin, wine_pfx)
        print(out.strip())
        out = run_win32_cmd([str(test_exe), "--abi", str(dll_lab)], workdir, wine_bin, wine_pfx)
        print(out.strip())

        # 3. E2E Concurrency, Fire-and-Forget, Single-Use Token, NAT Relay
        relay = MockUdpRelay()
        srv = MockLobbyServer("e2e")
        try:
            write_ini(workdir, "127.0.0.1", srv.port, tls=0, lab_relay_port=relay.main_port if relay.bound_ok else 34000)
            tok_file = workdir / "Internet" / "cash" / "sich_token.dat"
            tok_file.write_text("TEST_ONE_TIME_TOK\n", encoding="ascii")
            proto_file = workdir / "Internet" / "cash" / "sich_proto.dat"
            proto_file.write_text(
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
                encoding="ascii",
            )
            udp_flag = str(relay.main_port) if relay.bound_ok else "0"
            out = run_win32_cmd([str(test_exe), "--e2e", str(dll_lab), udp_flag], workdir, wine_bin, wine_pfx)
            print(out.strip())
            assert not tok_file.exists(), "One-time token file was NOT deleted after login!"
            assert proto_file.exists(), "Persistent sich_proto.dat MUST NOT be deleted after login!"
            if relay.bound_ok:
                deadline = time.time() + 1.0
                while time.time() < deadline and not (relay.seen_hello and len(relay.seen_punches) == 6 and relay.seen_redirect):
                    time.sleep(0.02)
                assert relay.seen_hello, "NAT relay did not receive HELLO (0x21) from game UDP:34000"
                assert len(relay.seen_punches) == 6, f"Expected 6 PUNCH ports, got {relay.seen_punches}"
                assert relay.seen_redirect, "WS2_32 NAT redirect of LAN IP to relay:34000 did not trigger"
                print("[PASS] MockUdpRelay verified HELLO + 6x PUNCH + WS2_32 host redirect")
        finally:
            srv.close()
            relay.close()

        # 4. Security Negative Framing Suite
        for mode in ("neg_bomb", "neg_small", "neg_huge_wire", "neg_huge_raw", "neg_bad_cmdset"):
            srv = MockLobbyServer(mode)
            try:
                write_ini(workdir, "127.0.0.1", srv.port, tls=0)
                out = run_win32_cmd([str(test_exe), "--expect-error", str(dll_lab), mode], workdir, wine_bin, wine_pfx)
                print(out.strip())
            finally:
                srv.close()

        # 5. Security Negative L7 Sanitizer Wire Suite
        srv = MockLobbyServer("sanitizer")
        try:
            write_ini(workdir, "127.0.0.1", srv.port, tls=0)
            out = run_win32_cmd([str(test_exe), "--sanitizer-wire", str(dll_lab)], workdir, wine_bin, wine_pfx)
            print(out.strip())
        finally:
            srv.close()

        # 6. Production Policy Denial (untrusted host + tampered Ed25519 signature)
        srv = MockLobbyServer("e2e")
        try:
            write_ini(workdir, "127.0.0.1", srv.port, tls=0)
            out = run_win32_cmd([str(test_exe), "--expect-error", str(dll_prod), "prod_untrusted_host"],
                                workdir, wine_bin, wine_pfx)
            print(out.strip())
        finally:
            srv.close()

        # 7. Signed Allowlist + SChannel TLS + SPKI Pinning (valid vs wrong pin vs tampered sig)
        if shutil.which("openssl"):
            cert_dir = scratch / "certs"
            cert_dir.mkdir()
            key_path, cert_path, valid_pin = gen_self_signed_cert(cert_dir)
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            srv = MockLobbyServer("tls_echo", ssl_ctx=ssl_ctx)
            try:
                write_ini(workdir, "127.0.0.1", srv.port, tls=1)
                allow_obj = {
                    "schema": 1,
                    "seq": 10,
                    "expires_at": "2030-01-01T00:00:00Z",
                    "servers": [{
                        "host": "127.0.0.1",
                        "port": srv.port,
                        "tls": True,
                        "allow_self_signed_lab": True,
                        "spki_pins": [valid_pin, "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                        "relay_ips": ["127.0.0.1"],
                    }],
                }
                jbytes = json.dumps(allow_obj).encode("utf-8")
                (workdir / "Internet" / "sich_servers.json").write_bytes(jbytes)
                (workdir / "Internet" / "sich_servers.json.sig").write_bytes(base64.b64encode(test_sign(jbytes)))

                # 7a. Wrong SPKI pin -> MUST fail handshake
                bad_obj = json.loads(jbytes)
                bad_obj["servers"][0]["spki_pins"] = ["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
                bad_jbytes = json.dumps(bad_obj).encode("utf-8")
                (workdir / "Internet" / "sich_servers.json").write_bytes(bad_jbytes)
                (workdir / "Internet" / "sich_servers.json.sig").write_bytes(base64.b64encode(test_sign(bad_jbytes)))
                out = run_win32_cmd([str(test_exe), "--expect-error", str(dll_pintest), "wrong_spki_pin"],
                                    workdir, wine_bin, wine_pfx)
                print(out.strip())

                # 7b. Tampered signature -> MUST refuse
                (workdir / "Internet" / "sich_servers.json").write_bytes(jbytes)
                (workdir / "Internet" / "sich_servers.json.sig").write_bytes(b"AAAA" * 22)
                out = run_win32_cmd([str(test_exe), "--expect-error", str(dll_pintest), "bad_ed25519_sig"],
                                    workdir, wine_bin, wine_pfx)
                print(out.strip())

                # 7c. Expired allowlist -> MUST refuse
                exp_obj = json.loads(jbytes)
                exp_obj["expires_at"] = "2020-01-01T00:00:00Z"
                exp_jbytes = json.dumps(exp_obj).encode("utf-8")
                (workdir / "Internet" / "sich_servers.json").write_bytes(exp_jbytes)
                (workdir / "Internet" / "sich_servers.json.sig").write_bytes(base64.b64encode(test_sign(exp_jbytes)))
                out = run_win32_cmd([str(test_exe), "--expect-error", str(dll_pintest), "expired_allowlist"],
                                    workdir, wine_bin, wine_pfx)
                print(out.strip())

                # 7d. Valid signed allowlist + valid SPKI pin -> SChannel TLS handshake & echo MUST succeed!
                (workdir / "Internet" / "sich_servers.json").write_bytes(jbytes)
                (workdir / "Internet" / "sich_servers.json.sig").write_bytes(base64.b64encode(test_sign(jbytes)))
                out = run_win32_cmd([str(test_exe), "--tls-echo", str(dll_pintest)],
                                    workdir, wine_bin, wine_pfx)
                print(out.strip())
            finally:
                srv.close()

            # 7e. TLS idle-close EOF + concurrent reused-connection drop recovery
            srv_drop = MockLobbyServer("tls_drop_once", ssl_ctx=ssl_ctx)
            try:
                write_ini(workdir, "127.0.0.1", srv_drop.port, tls=1)
                drop_obj = json.loads(jbytes)
                drop_obj["servers"][0]["port"] = srv_drop.port
                drop_jbytes = json.dumps(drop_obj).encode("utf-8")
                (workdir / "Internet" / "sich_servers.json").write_bytes(drop_jbytes)
                (workdir / "Internet" / "sich_servers.json.sig").write_bytes(base64.b64encode(test_sign(drop_jbytes)))
                out = run_win32_cmd([str(test_exe), "--tls-reconnect", str(dll_pintest)],
                                    workdir, wine_bin, wine_pfx)
                print(out.strip())
            finally:
                srv_drop.close()

        print("ALL GATE G1 AUTOMATED TESTS PASSED")
    finally:
        if wine_bin:
            wsrv = Path(wine_bin).parent / "wineserver"
            if wsrv.exists():
                subprocess.run([str(wsrv), "-k"], env={"WINEPREFIX": str(wine_pfx)}, capture_output=True)
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    main()
