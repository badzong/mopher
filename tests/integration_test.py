#!/usr/bin/env python3
"""
End-to-end integration and security test suite for mopherd (standalone SMTP
proxy with TLS termination) and mopherctl.

Supports running mopherd under Valgrind (--valgrind) to verify memory safety
across configuration parsing, ACL evaluation, control socket handling,
SMTP/STARTTLS/SMTPS protocol handling, lazy backend validation at RCPT TO,
RAM-to-disk message spilling, backend TLS/STARTTLS, XFORWARD/PROXY protocol,
SQLite3/memdb persistence, and filter modules (base, string, random, counter,
hitlist, clamav, spamd, geoip, greylist, msgmod, spf, dkim, dmarc, arc).
"""

import argparse
import os
import re
import signal
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from valgrind_profile import (
    SUPPORTED_TOOLS as VG_SUPPORTED_TOOLS,
    build_valgrind_cmd,
    check_valgrind_log as _check_vg_log,
)

MOPHERD = "/usr/sbin/mopherd"
MOPHERCTL = "/usr/sbin/mopherctl"
MODULE_DIR = "/usr/lib/mopher"
VALGRIND_TOOL = "memcheck"


def log(msg):
    print(f"[integration] {msg}", flush=True)


def run_cmd(cmd, check=True, timeout=120):
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise AssertionError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def generate_test_certs(tmpdir):
    """Generate self-signed RSA cert/key for server + backend TLS and DKIM/ARC."""
    cert_path = os.path.join(tmpdir, "server.crt")
    key_path = os.path.join(tmpdir, "server.key")
    run_cmd([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", key_path, "-out", cert_path,
        "-days", "1", "-nodes",
        "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ])
    return cert_path, key_path


def build_minimal_mmdb(path):
    """
    Build a minimal valid MaxMind DB (v2.0) IPv4/IPv6 file mapping
    127.0.0.0/24 -> country { iso_code: 'CH', names: { en: 'Switzerland' } }.
    """
    def encode_str(s):
        b = s.encode("utf-8")
        n = len(b)
        assert n < 29
        return bytes([(2 << 5) | n]) + b

    def encode_uint16(val):
        if val == 0:
            return bytes([(5 << 5) | 0])
        b = val.to_bytes(2, "big").lstrip(b"\x00")
        return bytes([(5 << 5) | len(b)]) + b

    def encode_uint32(val):
        if val == 0:
            return bytes([(6 << 5) | 0])
        b = val.to_bytes(4, "big").lstrip(b"\x00")
        return bytes([(6 << 5) | len(b)]) + b

    def encode_uint64(val):
        b = val.to_bytes(8, "big").lstrip(b"\x00") or b"\x00"
        return bytes([(0 << 5) | len(b), 2]) + b

    def encode_array(items):
        assert len(items) < 29
        out = bytearray([len(items), 4])
        for it in items:
            out.extend(it)
        return bytes(out)

    def encode_map(items):
        assert len(items) < 29
        out = bytearray([len(items), 0])
        for k, v in items:
            out.extend(encode_str(k))
            out.extend(v)
        return bytes(out)

    names_map = encode_map([("en", encode_str("Switzerland"))])
    country_map = encode_map([
        ("iso_code", encode_str("CH")),
        ("names", names_map),
    ])
    record_data = encode_map([("country", country_map)])

    ipv4_bits = [0] * 96 + [
        (val >> (7 - bit)) & 1
        for val in (127, 0, 0)
        for bit in range(8)
    ]
    node_count = len(ipv4_bits)
    data_ptr = node_count + 16

    tree = bytearray()
    for idx, bit in enumerate(ipv4_bits):
        next_target = data_ptr if idx == node_count - 1 else idx + 1
        left = next_target if bit == 0 else node_count
        right = next_target if bit == 1 else node_count
        tree.extend(left.to_bytes(3, "big"))
        tree.extend(right.to_bytes(3, "big"))

    metadata = encode_map([
        ("node_count", encode_uint32(node_count)),
        ("record_size", encode_uint16(24)),
        ("ip_version", encode_uint16(6)),
        ("database_type", encode_str("GeoLite2-Country")),
        ("languages", encode_array([encode_str("en")])),
        ("binary_format_major_version", encode_uint16(2)),
        ("binary_format_minor_version", encode_uint16(0)),
        ("build_epoch", encode_uint64(1700000000)),
        ("description", encode_map([("en", encode_str("Test DB"))])),
    ])

    marker = b"\xab\xcd\xefMaxMind.com"
    with open(path, "wb") as f:
        f.write(tree)
        f.write(b"\x00" * 16)
        f.write(record_data)
        f.write(marker)
        f.write(metadata)


class MockClamd:
    def __init__(self, sock_path):
        self.sock_path = sock_path
        self.stop_evt = threading.Event()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        self.srv.bind(sock_path)
        self.srv.listen(32)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _handle(self, conn):
        with conn:
            conn.settimeout(5.0)
            data = bytearray()
            while b"\x00" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data.extend(chunk)
            idx = data.find(b"\x00")
            rest = bytes(data[idx + 1:])
            payload = bytearray()
            while True:
                while len(rest) < 4:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    rest += chunk
                if len(rest) < 4:
                    break
                clen = struct.unpack("!I", rest[:4])[0]
                rest = rest[4:]
                if clen == 0:
                    break
                while len(rest) < clen:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    rest += chunk
                payload.extend(rest[:clen])
                rest = rest[clen:]

            if b"EICAR-TEST-MARKER" in payload:
                conn.sendall(b"stream: Eicar-Test-Signature FOUND\x00")
            else:
                conn.sendall(b"stream: OK\x00")

    def _run(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self):
        self.stop_evt.set()
        self.srv.close()
        self.thread.join(timeout=2)
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)


class MockSpamd:
    def __init__(self):
        self.stop_evt = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(32)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _handle(self, conn):
        with conn:
            conn.settimeout(5.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            hdr, body = buf.split(b"\r\n\r\n", 1)
            m = re.search(rb"Content-length:\s*(\d+)", hdr, re.I)
            clen = int(m.group(1)) if m else 0
            while len(body) < clen:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                body += chunk
            conn.sendall(b"SPAMD/1.1 0 EX_OK\r\n")
            time.sleep(0.01)
            if b"SPAM-TRIGGER" in body:
                conn.sendall(b"Spam: True ; 8.5 / 5.0\r\n\r\nTEST_RULE_A,TEST_RULE_B\r\n")
            else:
                conn.sendall(b"Spam: False ; 0.1 / 5.0\r\n\r\nHAM_RULE\r\n")

    def _run(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self):
        self.stop_evt.set()
        self.srv.close()
        self.thread.join(timeout=2)


class MockBackendMTA:
    """
    Programmable receiving MTA supporting plaintext, STARTTLS, implicit TLS,
    HAProxy PROXY v1, Postfix XFORWARD, recipient rejection, EOM rejection,
    and simulated idle-drop between RCPT TO and DATA.
    """
    def __init__(self, cert_path=None, key_path=None,
                 implicit_tls=False, allow_starttls=False,
                 expect_proxy=False, allow_xforward=True):
        self.stop_evt = threading.Event()
        self.lock = threading.Lock()
        self.conn_count = 0
        self.messages = []       # list of dicts: {from, rcpts, data, xforward, proxy, tls}
        self.reject_rcpts = set()
        self.reject_mail_from = set()
        self.eom_reject_marker = None
        self.drop_next_after_rcpt = False
        self.expect_proxy = expect_proxy
        self.allow_xforward = allow_xforward
        self.implicit_tls = implicit_tls
        self.allow_starttls = allow_starttls

        self.ssl_ctx = None
        if cert_path and key_path and (implicit_tls or allow_starttls):
            self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ssl_ctx.load_cert_chain(cert_path, key_path)

        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(32)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _readline(self, sock, buf):
        while b"\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                return None, buf
            buf += chunk
        line, buf = buf.split(b"\n", 1)
        if line.endswith(b"\r"):
            line = line[:-1]
        return line, buf

    def _handle(self, raw_conn):
        with self.lock:
            self.conn_count += 1
        conn = raw_conn
        conn.settimeout(10.0)
        buf = b""
        proxy_line = None
        xforward_line = None
        tls_active = False
        mail_from = None
        rcpts = []

        try:
            if self.expect_proxy:
                line, buf = self._readline(conn, buf)
                if line is None:
                    return
                proxy_line = line.decode("ascii", errors="replace")

            if self.implicit_tls:
                conn = self.ssl_ctx.wrap_socket(conn, server_side=True)
                tls_active = True

            conn.sendall(b"220 mock-backend.local ESMTP\r\n")

            while True:
                line, buf = self._readline(conn, buf)
                if line is None:
                    break
                text = line.decode("utf-8", errors="replace")
                upper = text.upper()

                if upper.startswith("EHLO "):
                    caps = ["250-mock-backend.local"]
                    if self.allow_starttls and not tls_active:
                        caps.append("250-STARTTLS")
                    if self.allow_xforward:
                        caps.append("250-XFORWARD NAME ADDR PROTO HELO IDENT SOURCE")
                    caps.append("250 8BITMIME")
                    conn.sendall(("\r\n".join(caps) + "\r\n").encode())
                elif upper == "STARTTLS" and self.allow_starttls and not tls_active:
                    conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                    conn = self.ssl_ctx.wrap_socket(conn, server_side=True)
                    tls_active = True
                    buf = b""
                elif upper.startswith("XFORWARD "):
                    xforward_line = text
                    conn.sendall(b"250 2.0.0 Ok\r\n")
                elif upper.startswith("MAIL FROM:"):
                    m = re.search(r"<([^>]*)>", text)
                    mail_from = m.group(1) if m else ""
                    rcpts = []
                    if mail_from.lower() in self.reject_mail_from:
                        conn.sendall(b"550 5.1.8 Sender rejected by backend\r\n")
                        mail_from = None
                    else:
                        conn.sendall(b"250 2.1.0 Ok\r\n")
                elif upper.startswith("RCPT TO:"):
                    m = re.search(r"<([^>]*)>", text)
                    rcpt = m.group(1) if m else ""
                    if rcpt.lower() in self.reject_rcpts:
                        conn.sendall(b"550 5.1.1 User unknown\r\n")
                    else:
                        rcpts.append(rcpt)
                        conn.sendall(b"250 2.1.5 Ok\r\n")
                        with self.lock:
                            should_drop = self.drop_next_after_rcpt
                            if should_drop:
                                self.drop_next_after_rcpt = False
                        if should_drop:
                            break
                elif upper == "RSET":
                    mail_from = None
                    rcpts = []
                    conn.sendall(b"250 2.0.0 Ok\r\n")
                elif upper == "DATA":
                    conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    msg_lines = []
                    while True:
                        dline, buf = self._readline(conn, buf)
                        if dline is None:
                            return
                        if dline == b".":
                            break
                        if dline.startswith(b".."):
                            dline = dline[1:]
                        msg_lines.append(dline)
                    raw_msg = b"\r\n".join(msg_lines) + b"\r\n"
                    if self.eom_reject_marker and self.eom_reject_marker in raw_msg:
                        conn.sendall(b"451 4.3.0 Backend storage full\r\n")
                    else:
                        with self.lock:
                            qid = f"BEQ{len(self.messages) + 1:04d}"
                            self.messages.append({
                                "from": mail_from,
                                "rcpts": list(rcpts),
                                "data": raw_msg,
                                "xforward": xforward_line,
                                "proxy": proxy_line,
                                "tls": tls_active,
                                "qid": qid,
                            })
                        conn.sendall(f"250 2.0.0 Ok: queued as {qid}\r\n".encode())
                    mail_from = None
                    rcpts = []
                elif upper == "QUIT":
                    conn.sendall(b"221 2.0.0 Bye\r\n")
                    break
                else:
                    conn.sendall(b"502 5.5.1 Unknown\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _run(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self):
        self.stop_evt.set()
        self.srv.close()
        self.thread.join(timeout=2)


def wait_for_tcp_port(port, proc, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise AssertionError(
                f"mopherd exited early ({proc.returncode})\nSTDOUT:\n{out}\nSTDERR:\n{err}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"Timed out waiting for TCP port {port}")


def check_binary_hardening():
    log("Checking ELF hardening (NX stack, PIE, Full RELRO, stack canary, no RPATH/TEXTREL/banned APIs) & linkages...")

    ldd_mopherd = run_cmd(["ldd", MOPHERD]).stdout
    is_asan = "libasan.so" in ldd_mopherd

    expected_mods = [
        "mopher_base.so", "mopher_clamav.so", "mopher_counter.so", "mopher_dblog.so",
        "mopher_dnsbl.so", "mopher_hitlist.so", "mopher_memdb.so",
        "mopher_random.so", "mopher_rspamd.so", "mopher_spamd.so", "mopher_string.so",
        "mopher_spf.so", "mopher_dkim.so", "mopher_dmarc.so", "mopher_arc.so",
        "mopher_bdb.so", "mopher_mysql.so", "mopher_pgsql.so", "mopher_mongodb.so",
        "mopher_sqlite3.so", "mopher_geoip.so",
    ]
    mod_paths = [os.path.join(MODULE_DIR, mod) for mod in expected_mods]
    for path in mod_paths:
        assert os.path.isfile(path), f"Missing compiled module: {path}"
    installed_sos = sorted(f for f in os.listdir(MODULE_DIR) if f.endswith(".so"))
    assert installed_sos == sorted(expected_mods), (
        f"Unexpected .so files in {MODULE_DIR}: {installed_sos}"
    )

    banned_syms = re.compile(r"\sU\s+(?:gets|mktemp|tmpnam)(?:@|$)")

    for binary in (MOPHERD, MOPHERCTL):
        hdr = run_cmd(["readelf", "-h", binary]).stdout
        assert re.search(r"Type:\s+DYN\b", hdr), f"Binary is not PIE (ET_DYN): {binary}\n{hdr}"

        if not is_asan:
            syms = run_cmd(["nm", "-D", binary]).stdout
            assert "__stack_chk_fail" in syms, f"Stack protector missing in {binary}"

    for elf in [MOPHERD, MOPHERCTL] + mod_paths:
        phdrs = run_cmd(["readelf", "-lW", elf]).stdout
        m = re.search(r"GNU_STACK\s+.*\s(RW[E ]?)\s", phdrs)
        assert m is not None, f"GNU_STACK not found in {elf}"
        assert "E" not in m.group(1), f"Executable stack detected in {elf}: {m.group(1)}"
        assert "GNU_RELRO" in phdrs, f"GNU_RELRO missing in {elf}"

        dyn = run_cmd(["readelf", "-dW", elf]).stdout
        has_bind_now = (
            "(BIND_NOW)" in dyn
            or re.search(r"\(FLAGS\).*\bBIND_NOW\b", dyn) is not None
            or re.search(r"\(FLAGS_1\).*\bNOW\b", dyn) is not None
        )
        assert has_bind_now, f"Full RELRO (BIND_NOW) missing in {elf}:\n{dyn}"
        assert "(TEXTREL)" not in dyn and not re.search(r"\(FLAGS\).*\bTEXTREL\b", dyn), (
            f"TEXTREL detected in {elf}:\n{dyn}"
        )
        assert "(RPATH)" not in dyn and "(RUNPATH)" not in dyn, (
            f"RPATH/RUNPATH detected in {elf}:\n{dyn}"
        )

        syms = run_cmd(["nm", "-D", elf]).stdout
        bad = banned_syms.search(syms)
        assert bad is None, f"Banned unsafe libc symbol in {elf}: {bad.group(0)}"

    assert "libmilter" not in ldd_mopherd, f"libmilter still linked!\n{ldd_mopherd}"
    assert "libssl.so" in ldd_mopherd, f"OpenSSL libssl not linked:\n{ldd_mopherd}"
    assert "libcrypto.so" in ldd_mopherd, f"OpenSSL libcrypto not linked:\n{ldd_mopherd}"
    assert "libidn2.so" in ldd_mopherd, f"libidn2 not linked:\n{ldd_mopherd}"
    assert "libidn.so" not in ldd_mopherd, f"Legacy libidn still linked:\n{ldd_mopherd}"

    geoip_so = os.path.join(MODULE_DIR, "mopher_geoip.so")
    ldd_geoip = run_cmd(["ldd", geoip_so]).stdout
    assert "libmaxminddb.so" in ldd_geoip, f"mopher_geoip.so not linked against libmaxminddb:\n{ldd_geoip}"

    log(f"ELF hardening (PIE, Full RELRO, NX, canary, no RPATH/TEXTREL/banned APIs) & {len(expected_mods)} modules verified.")


def valgrind_prefix(vg_log, enable_vg):
    return build_valgrind_cmd(vg_log, enable_vg, tool=VALGRIND_TOOL)


def check_valgrind_log(vg_log, label):
    _check_vg_log(vg_log, label, tool=VALGRIND_TOOL)
    if VALGRIND_TOOL == "memcheck":
        log(f"Valgrind (memcheck) clean (0 errors, 0 leaks, 0 leaked FDs) for {label}.")
    else:
        log(f"Valgrind ({VALGRIND_TOOL}) clean (0 errors) for {label}.")


def test_config_and_acl_cli(tmpdir, enable_vg):
    log("Testing mopherd -C config/ACL validation (and removal of {macro} syntax)...")
    valid_conf = os.path.join(tmpdir, "valid.conf")
    valid_acl = os.path.join(tmpdir, "valid.acl")
    with open(valid_conf, "w") as f:
        f.write(
            f'mopherd_user = "root"\n'
            f'mopherd_group = "root"\n'
            f'acl_path = "{valid_acl}"\n'
            f'control_socket = "unix:{tmpdir}/c.sock"\n'
            f'listen_socket = "inet:2525@127.0.0.1"\n'
            f'backend_socket = "inet:10026@127.0.0.1"\n'
        )
    with open(valid_acl, "w") as f:
        f.write(
            'connect strlen(server_name) > 0 && strlen(daemon_name) > 0 continue\n'
            'eom lower("TEST") == "test" && strlen("abc") == 3 accept\n'
        )

    vg_log = os.path.join(tmpdir, "vg_cli_ok.log")
    cmd = valgrind_prefix(vg_log, enable_vg) + [MOPHERD, "-C", "-c", valid_conf]
    res = run_cmd(cmd, check=False)
    if res.returncode != 0:
        vg_txt = ""
        if enable_vg and os.path.exists(vg_log):
            with open(vg_log, "r", errors="replace") as f:
                vg_txt = "\nVALGRIND:\n" + f.read()
        raise AssertionError(
            f"mopherd -C failed ({res.returncode}):\n{res.stdout}\n{res.stderr}{vg_txt}"
        )
    if enable_vg:
        check_valgrind_log(vg_log, "mopherd -C (valid)")

    # Legacy {macro} syntax must be rejected cleanly
    macro_acl = os.path.join(tmpdir, "macro.acl")
    macro_conf = os.path.join(tmpdir, "macro.conf")
    with open(macro_acl, "w") as f:
        f.write('connect strlen({j}) > 0 continue\n')
    with open(macro_conf, "w") as f:
        f.write(f'acl_path = "{macro_acl}"\n')
    res = run_cmd([MOPHERD, "-C", "-c", macro_conf], check=False)
    assert res.returncode != 0, "Expected removed {macro} syntax to be rejected!"

    # Type confusion regression
    bad_type_conf = os.path.join(tmpdir, "bad_type.conf")
    with open(bad_type_conf, "w") as f:
        f.write(f'acl_path = "{valid_acl}"\nconnect_timeout = "not_an_integer"\n')
    res = run_cmd([MOPHERD, "-C", "-c", bad_type_conf], check=False)
    assert res.returncode != 0

    log("mopherd -C validation tests passed.")


def smtp_send_raw(port, lines, use_ssl=False, ssl_ctx=None):
    """Send raw SMTP commands and return list of reply lines."""
    s = socket.create_connection(("127.0.0.1", port), timeout=10.0)
    if use_ssl:
        s = ssl_ctx.wrap_socket(s, server_hostname="localhost")
    replies = []
    try:
        s.settimeout(5.0)
        buf = b""
        def read_resp():
            nonlocal buf
            out = []
            while True:
                while b"\n" not in buf:
                    c = s.recv(4096)
                    if not c:
                        return out
                    buf += c
                line, buf = buf.split(b"\n", 1)
                line = line.rstrip(b"\r").decode("utf-8", errors="replace")
                out.append(line)
                if len(line) < 4 or line[3] != "-":
                    return out
        replies.append(read_resp())
        for raw in lines:
            s.sendall(raw)
            replies.append(read_resp())
    finally:
        s.close()
    return replies


def test_live_proxy(tmpdir, cert_path, key_path, enable_vg):
    log("Starting mock backends (Receiving MTA, clamd, spamd) & GeoIP MMDB...")
    clamd_sock = os.path.join(tmpdir, "clamd.sock")
    ctrl_sock = os.path.join(tmpdir, "ctrl.sock")
    spool_dir = os.path.join(tmpdir, "spool")
    os.makedirs(spool_dir, exist_ok=True)
    pid_file = os.path.join(tmpdir, "mopherd.pid")
    mmdb_path = os.path.join(tmpdir, "test.mmdb")
    sqlite_greylist = os.path.join(tmpdir, "greylist.sqlite3")
    sqlite_hitlist = os.path.join(tmpdir, "hitlist.sqlite3")
    sqlite_counter = os.path.join(tmpdir, "counter.sqlite3")

    build_minimal_mmdb(mmdb_path)
    clamd = MockClamd(clamd_sock)
    spamd = MockSpamd()
    backend = MockBackendMTA(allow_xforward=True)
    backend.reject_rcpts.add("unknown@example.org")
    backend.reject_mail_from.add("backend-reject-from@example.com")
    backend.eom_reject_marker = b"BACKEND-EOM-TEMPFAIL"

    listen_port = get_free_port()
    smtps_port = get_free_port()
    conf_path = os.path.join(tmpdir, "live.conf")
    acl_path = os.path.join(tmpdir, "live.acl")

    with open(conf_path, "w") as f:
        f.write(f"""
mopherd_user = "root"
mopherd_group = "root"
hostname = "proxy.mopher.test"
daemon_name = "mopher-proxy-test"
acl_path = "{acl_path}"
listen_socket = "inet:{listen_port}@127.0.0.1"
smtps_socket = "inet:{smtps_port}@127.0.0.1"
backend_socket = "inet:{backend.port}@127.0.0.1"
backend_xforward = 1
tls_cert = "{cert_path}"
tls_key = "{key_path}"
tls_min_version = "TLSv1.2"
message_memory_limit = 4096
message_max_size = 524288
spool_dir = "{spool_dir}"
max_connections = 64
max_connections_per_ip = 20
rdns_lookup = 0
control_socket = "unix:{ctrl_sock}"
clamav_socket = "unix:{clamd_sock}"
spamd_socket = "inet:{spamd.port}@127.0.0.1"
modules[geoip] = 1
geoip_database = "{mmdb_path}"
mopher_header = 1
mopher_header_name = "X-mopher"
dkim_sign = 1
dkim_domain = "mopher.test"
dkim_selector = "sel1"
dkim_key = "{key_path}"
auth_results_header = 1
arc_seal = 1
arc_domain = "mopher.test"
arc_selector = "arc1"
arc_key = "{key_path}"
watchdog_stage_timeout = 30

table[greylist] = {{
    driver = "sqlite3",
    path = "{sqlite_greylist}"
}}
table[test_hits] = {{
    driver = "sqlite3",
    path = "{sqlite_hitlist}"
}}
table[counter_relay] = {{
    driver = "sqlite3",
    path = "{sqlite_counter}"
}}
hitlist[test_hits] = {{
    keys = ( "hostaddr" ),
    timeout = 3600
}}
""")

    with open(acl_path, "w") as f:
        f.write("""
connect server_name != "proxy.mopher.test" reject reply "550" message "server_name mismatch"
connect daemon_name != "mopher-proxy-test" reject reply "550" message "daemon_name mismatch"
connect strlen(server_version) == 0 reject reply "550" message "server_version empty"
connect lower("HELLO") != "hello" reject reply "550" message "lower failed"
connect strlen("hello") != 5 reject reply "550" message "strlen failed"
connect strcmp("a", "b") >= 0 reject reply "550" message "strcmp failed"
connect mailaddr("Test <User@Example.COM>") != "User@Example.COM" reject reply "550" message "mailaddr failed"
connect type(42) != "INT" reject reply "550" message "type failed"
connect size("abc") != 4 reject reply "550" message "size failed"
connect cast(INT, "42") != 42 reject reply "550" message "cast failed"
connect 192.168.1.5 / 24 != 192.168.1.0 reject reply "550" message "prefix failed"
connect random() < 0 reject reply "550" message "random failed"
connect geoip_country_code != "CH" reject reply "550" message "geoip cc failed"
connect geoip_country_name != "Switzerland" reject reply "550" message "geoip cn failed"
connect continue

envfrom envfrom_addr == "early-reject@example.com" reject reply "550" xcode "5.7.1" message "Early sender reject"
envfrom continue

envrcpt envrcpt_addr == "greylist-me@example.org" greylist delay 10s reply "451" xcode "4.7.1" message "Greylisted for test"
envrcpt continue

eom !(clamav_virus is null) reject reply "550" xcode "5.7.1" message "Virus detected"
eom spamd_spam == 1 && spamd_score >= 5.0 && "TEST_RULE_A" in spamd_symbols reject reply "550" xcode "5.7.1" message "Spam rejected"
eom !("HAM_RULE" in spamd_symbols) reject reply "550" message "Ham rule missing"
eom envrcpt_addr == "discard-me@example.org" discard
eom envrcpt_addr == "rewrite-me@example.org" change from "rewritten-sender@mopher.test"
eom envrcpt_addr == "rewrite-me@example.org" add rcpt "extra@example.org"
eom envrcpt_addr == "rewrite-me@example.org" delete rcpt "<rewrite-me@example.org>"
eom envrcpt_addr == "rewrite-me@example.org" change body "Replaced body content\r\n"
eom add header "X-Test-Hits" value cast(STRING, test_hits)
eom add header "X-Test-GeoIP" value geoip_country_code
eom add header "X-Test-Proto" value protocol
eom tls_active == 1 add header "X-Test-TLS" value tls_version
eom accept
""")

    vg_log = os.path.join(tmpdir, "vg_daemon.log")
    daemon_cmd = valgrind_prefix(vg_log, enable_vg) + [
        MOPHERD, "-f", "-c", conf_path, "-p", pid_file
    ]
    log(f"Launching mopherd SMTP proxy ({'Valgrind' if enable_vg else 'native'})...")
    proc = subprocess.Popen(
        daemon_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )

    client_ssl_ctx = ssl.create_default_context(cafile=cert_path)
    client_ssl_ctx.check_hostname = True

    try:
        wait_for_tcp_port(listen_port, proc, timeout=(45.0 if enable_vg else 10.0))
        wait_for_tcp_port(smtps_port, proc, timeout=5.0)
        assert os.path.exists(ctrl_sock), "Control socket missing"
        log(f"mopherd listening on SMTP:{listen_port}, SMTPS:{smtps_port}, ctrl:{ctrl_sock}")

        # 1. Control socket + mopherctl + format-string probes
        log("1. Testing mopherctl & control socket hardening...")
        vg_ctl_1 = os.path.join(tmpdir, "vg_mopherctl_1.log")
        ctl_prefix_1 = (
            valgrind_prefix(vg_ctl_1, enable_vg)
            if (enable_vg and VALGRIND_TOOL == "memcheck")
            else []
        )
        res = run_cmd(ctl_prefix_1 + [MOPHERCTL, "-c", conf_path, "greylist", "dump"])
        assert res.returncode == 0
        if ctl_prefix_1:
            check_valgrind_log(vg_ctl_1, "mopherctl greylist dump (initial)")
        for probe in (b"%n%s%p%x\n", b"   \t  \n", b"unknown_cmd %n%n\n"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5.0)
                s.connect(ctrl_sock)
                s.sendall(probe)
                s.shutdown(socket.SHUT_WR)
                _ = s.recv(4096)

        # 2. Lazy backend connect: early envfrom reject must NOT touch backend
        log("2. Testing lazy backend connect (0 backend conns on early reject)...")
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("client.test")
            code, msg = smtp.mail("early-reject@example.com")
            assert code == 550 and b"Early sender reject" in msg, f"Got {code} {msg}"
        assert backend.conn_count == 0, f"Backend should NOT be contacted yet, got {backend.conn_count}"

        # 3. Live recipient validation + HAM + DKIM/ARC/X-mopher/Received/XFORWARD
        log("3. Testing live RCPT TO validation, HAM delivery, DKIM/ARC/X-mopher/XFORWARD...")
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("client.test")
            assert smtp.mail("alice@example.com")[0] == 250
            # Unknown recipient rejected live by backend
            code, msg = smtp.rcpt("unknown@example.org")
            assert code == 550 and b"User unknown" in msg, f"Got {code} {msg}"
            # Valid recipient accepted live by backend
            code, _ = smtp.rcpt("bob@example.org")
            assert code == 250
            code, _ = smtp.data(
                "From: Alice <alice@example.com>\r\n"
                "To: bob@example.org\r\n"
                "Subject: Hello Proxy\r\n"
                "Message-ID: <ham1@example.com>\r\n"
                "\r\n"
                "Clean test message body.\r\n"
            )
            assert code == 250

        assert len(backend.messages) == 1
        m1 = backend.messages[-1]
        assert m1["from"] == "alice@example.com"
        assert m1["rcpts"] == ["bob@example.org"]
        assert m1["xforward"] and "ADDR=127.0.0.1" in m1["xforward"], f"Missing XFORWARD: {m1['xforward']}"
        assert b"Received: from client.test" in m1["data"]
        assert b"X-Test-Hits: 1\r\n" in m1["data"]
        assert b"X-Test-GeoIP: CH\r\n" in m1["data"]
        assert b"X-Test-Proto: ESMTP\r\n" in m1["data"]
        assert b"X-mopher:" in m1["data"]
        assert b"DKIM-Signature:" in m1["data"]
        assert b"Authentication-Results:" in m1["data"]
        assert b"ARC-Seal:" in m1["data"]

        # 4. Client STARTTLS upgrade
        log("4. Testing client STARTTLS termination and native TLS symbols...")
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("tlsclient.test")
            assert smtp.has_extn("starttls")
            smtp.starttls(context=client_ssl_ctx)
            smtp.ehlo("tlsclient.test")
            smtp.sendmail(
                "alice@example.com",
                ["bob@example.org"],
                "From: alice@example.com\r\nSubject: Over STARTTLS\r\n\r\nEncrypted payload.\r\n",
            )
        m2 = backend.messages[-1]
        assert b"X-Test-Proto: ESMTPS\r\n" in m2["data"]
        assert b"X-Test-TLS: TLSv1." in m2["data"]
        assert b"X-Test-Hits: 2\r\n" in m2["data"]

        # 5. Implicit TLS (SMTPS / port 465)
        log("5. Testing implicit TLS (smtps_socket)...")
        with smtplib.SMTP_SSL("127.0.0.1", smtps_port, timeout=10, context=client_ssl_ctx) as smtp:
            smtp.ehlo("smtpsclient.test")
            smtp.sendmail(
                "alice@example.com",
                ["bob@example.org"],
                "From: alice@example.com\r\nSubject: Over SMTPS\r\n\r\nImplicit TLS payload.\r\n",
            )
        m3 = backend.messages[-1]
        assert b"X-Test-Proto: ESMTPS\r\n" in m3["data"]
        assert b"X-Test-TLS: TLSv1." in m3["data"]

        # 6. Disk-spill buffering (> 4096 bytes) + dot-stuffing round-trip + clean spool_dir
        log("6. Testing RAM-to-disk message spilling (>4KiB) and dot-stuffing...")
        big_body = ("A" * 78 + "\r\n") * 250 + ".leading-dot-line\r\n..double-dot-line\r\nEND\r\n"
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("big.test")
            smtp.sendmail(
                "alice@example.com",
                ["bob@example.org"],
                "From: alice@example.com\r\nSubject: Big Disk Spilled\r\n\r\n" + big_body,
            )
        m_big = backend.messages[-1]
        assert b"\r\n.leading-dot-line\r\n..double-dot-line\r\nEND\r\n" in m_big["data"]
        assert b"DKIM-Signature:" in m_big["data"]
        assert os.listdir(spool_dir) == [], f"Leaked spool files: {os.listdir(spool_dir)}"

        # 7. EOM envelope msgmod (change from, add rcpt, delete rcpt, change body via RSET+replay)
        log("7. Testing EOM envelope msgmod (change from, add/delete rcpt, change body)...")
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("mod.test")
            smtp.sendmail(
                "alice@example.com",
                ["rewrite-me@example.org"],
                "From: alice@example.com\r\nSubject: Rewrite\r\n\r\nOriginal body\r\n",
            )
        m_mod = backend.messages[-1]
        assert m_mod["from"] == "rewritten-sender@mopher.test", f"From not rewritten: {m_mod['from']}"
        assert m_mod["rcpts"] == ["extra@example.org"], f"Rcpts not rewritten: {m_mod['rcpts']}"
        assert b"\r\n\r\nReplaced body content\r\n" in m_mod["data"]

        # 8. ClamAV virus & SpamAssassin spam rejection at EOM (backend gets NO DATA)
        log("8. Testing ClamAV virus & SpamAssassin spam EOM rejection...")
        msgs_before = len(backend.messages)
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("virus.test")
            assert smtp.mail("alice@example.com")[0] == 250
            assert smtp.rcpt("bob@example.org")[0] == 250
            code, msg = smtp.data("Subject: Infected\r\n\r\nPayload EICAR-TEST-MARKER\r\n")
            assert code == 550 and b"Virus detected" in msg, f"Got {code} {msg}"

        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("spam.test")
            assert smtp.mail("alice@example.com")[0] == 250
            assert smtp.rcpt("bob@example.org")[0] == 250
            code, msg = smtp.data("Subject: SPAM-TRIGGER\r\n\r\nBuy now!\r\n")
            assert code == 550 and b"Spam rejected" in msg, f"Got {code} {msg}"
        assert len(backend.messages) == msgs_before

        # 9. Discard action: client sees 250 OK, backend receives NO message
        log("9. Testing discard action...")
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("discard.test")
            smtp.sendmail(
                "alice@example.com",
                ["discard-me@example.org"],
                "Subject: Drop me\r\n\r\nShould be silently discarded.\r\n",
            )
        assert len(backend.messages) == msgs_before

        # 10. Greylisting + mopherctl greylist dump/pass + retry delivery
        log("10. Testing greylist 451 at RCPT TO (no backend hit) + mopherctl pass...")
        conns_before = backend.conn_count
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("grey.test")
            assert smtp.mail("new@example.net")[0] == 250
            code, msg = smtp.rcpt("greylist-me@example.org")
            assert code == 451 and b"Greylisted" in msg, f"Got {code} {msg}"
        assert backend.conn_count == conns_before, "Greylisted RCPT must not connect to backend"

        vg_ctl_2 = os.path.join(tmpdir, "vg_mopherctl_2.log")
        vg_ctl_3 = os.path.join(tmpdir, "vg_mopherctl_3.log")
        ctl_prefix_2 = (
            valgrind_prefix(vg_ctl_2, enable_vg)
            if (enable_vg and VALGRIND_TOOL == "memcheck")
            else []
        )
        ctl_prefix_3 = (
            valgrind_prefix(vg_ctl_3, enable_vg)
            if (enable_vg and VALGRIND_TOOL == "memcheck")
            else []
        )
        res = run_cmd(ctl_prefix_2 + [MOPHERCTL, "-c", conf_path, "greylist", "dump"])
        assert "127.0.0.1: new@example.net > greylist-me@example.org" in res.stdout, res.stdout
        if ctl_prefix_2:
            check_valgrind_log(vg_ctl_2, "mopherctl greylist dump")
        run_cmd(
            ctl_prefix_3
            + [MOPHERCTL, "-c", conf_path, "greylist", "pass", "127.0.0.1", "new@example.net", "greylist-me@example.org"]
        )
        if ctl_prefix_3:
            check_valgrind_log(vg_ctl_3, "mopherctl greylist pass")

        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("grey.test")
            smtp.sendmail(
                "new@example.net",
                ["greylist-me@example.org"],
                "Subject: Passed\r\n\r\nNow allowed.\r\n",
            )
        assert len(backend.messages) == msgs_before + 1

        # 11. Backend EOM tempfail propagation & Backend MAIL FROM rejection at RCPT TO
        log("11. Testing backend EOM 451 propagation & backend MAIL FROM rejection...")
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("beerr.test")
            assert smtp.mail("alice@example.com")[0] == 250
            assert smtp.rcpt("bob@example.org")[0] == 250
            code, msg = smtp.data("Subject: Fail\r\n\r\nBACKEND-EOM-TEMPFAIL\r\n")
            assert code == 451 and b"storage full" in msg, f"Got {code} {msg}"

        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("bemail.test")
            assert smtp.mail("backend-reject-from@example.com")[0] == 250
            code, msg = smtp.rcpt("bob@example.org")
            assert code == 550 and b"Sender rejected by backend" in msg, f"Got {code} {msg}"

        # 12. Backend idle-drop recovery between RCPT TO and DATA
        log("12. Testing transparent reconnect & replay on backend idle drop...")
        msgs_before_drop = len(backend.messages)
        backend.drop_next_after_rcpt = True
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("drop.test")
            smtp.sendmail(
                "alice@example.com",
                ["bob@example.org"],
                "Subject: After Idle Drop\r\n\r\nMust reconnect and deliver.\r\n",
            )
        assert len(backend.messages) == msgs_before_drop + 1

        # 13. Security checks: bare-LF smuggling, STARTTLS injection, oversized SIZE, PIPELINING
        log("13. Testing SMTP smuggling, STARTTLS injection, SIZE limit, and PIPELINING...")
        # Bare LF in command rejected
        r = smtp_send_raw(listen_port, [b"EHLO smuggle.test\n"])
        assert any("500" in line for line in r[1]), f"Expected 500 on bare LF, got {r}"

        # Bare LF in DATA rejected
        r = smtp_send_raw(listen_port, [
            b"EHLO smuggle.test\r\n",
            b"MAIL FROM:<alice@example.com>\r\n",
            b"RCPT TO:<bob@example.org>\r\n",
            b"DATA\r\n",
            b"Subject: Smuggle\r\n\r\nfoo\n.\nbar\r\n.\r\n",
        ])
        assert any("550" in line for line in r[-1]), f"Expected 550 on bare LF in DATA, got {r}"

        # STARTTLS pipelined plaintext injection rejected
        r = smtp_send_raw(listen_port, [b"EHLO inj.test\r\n", b"STARTTLS\r\nMAIL FROM:<evil@x>\r\n"])
        assert any("501" in line for line in r[2]), f"Expected 501 on STARTTLS injection, got {r}"

        # Oversized SIZE rejected at MAIL FROM
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("size.test")
            code, _ = smtp.mail("alice@example.com", options=["SIZE=999999999"])
            assert code == 552, f"Expected 552 for oversized SIZE, got {code}"

        # PIPELINING batch
        msgs_before_pipe = len(backend.messages)
        with socket.create_connection(("127.0.0.1", listen_port), timeout=10) as s:
            _ = s.recv(4096)  # 220
            s.sendall(b"EHLO pipe.test\r\n")
            _ = s.recv(4096)  # 250-...
            s.sendall(
                b"MAIL FROM:<alice@example.com>\r\n"
                b"RCPT TO:<bob@example.org>\r\n"
                b"DATA\r\n"
            )
            resp = b""
            while b"354 " not in resp:
                resp += s.recv(4096)
            s.sendall(b"Subject: Pipelined\r\n\r\nBody\r\n.\r\nQUIT\r\n")
            fin = b""
            while b"221 " not in fin:
                c = s.recv(4096)
                if not c:
                    break
                fin += c
            assert b"250 " in fin
        assert len(backend.messages) == msgs_before_pipe + 1

        # 14. Concurrent multi-threaded stress (10 threads, mix of plaintext + STARTTLS)
        log("14. Running concurrent multi-threaded SMTP/STARTTLS stress test...")
        errors = []
        def worker(idx):
            try:
                with smtplib.SMTP("127.0.0.1", listen_port, timeout=(60 if enable_vg else 15)) as smtp:
                    smtp.ehlo(f"worker{idx}.test")
                    if idx % 2 == 0:
                        smtp.starttls(context=client_ssl_ctx)
                        smtp.ehlo(f"worker{idx}.test")
                    body = ("B" * 60 + "\r\n") * (90 if idx % 3 == 0 else 5)
                    smtp.sendmail(
                        "alice@example.com",
                        ["bob@example.org"],
                        f"From: alice@example.com\r\nSubject: Worker {idx}\r\n\r\n{body}",
                    )
            except Exception as e:
                errors.append((idx, e))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors, f"Concurrent worker failures: {errors}"
        assert os.listdir(spool_dir) == [], f"Spool dir not empty after stress: {os.listdir(spool_dir)}"

        # 15. Clean SIGTERM shutdown & Valgrind check
        log("15. Sending SIGTERM for clean shutdown...")
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=30)
        if proc.returncode != 0:
            vg_txt = ""
            if enable_vg and os.path.exists(vg_log):
                with open(vg_log, "r", errors="replace") as f:
                    vg_txt = "\nVALGRIND:\n" + f.read()
            raise AssertionError(
                f"mopherd exited with code {proc.returncode} on SIGTERM\n"
                f"STDOUT:\n{out}\nSTDERR:\n{err}{vg_txt}"
            )
        if enable_vg:
            check_valgrind_log(vg_log, "mopherd live proxy")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
        backend.close()
        clamd.close()
        spamd.close()


def test_backend_tls_and_proxy_proto(tmpdir, cert_path, key_path, enable_vg):
    """Verify backend STARTTLS + HAProxy PROXY v1 AND backend implicit TLS."""
    for mode in ("starttls", "implicit"):
        log(f"Testing backend_tls='{mode}' + HAProxy PROXY v1...")
        be = MockBackendMTA(
            cert_path=cert_path,
            key_path=key_path,
            implicit_tls=(mode == "implicit"),
            allow_starttls=(mode == "starttls"),
            expect_proxy=True,
            allow_xforward=False,
        )
        listen_port = get_free_port()
        conf_path = os.path.join(tmpdir, f"be_{mode}.conf")
        acl_path = os.path.join(tmpdir, f"be_{mode}.acl")
        ctrl_sock = os.path.join(tmpdir, f"ctrl_{mode}.sock")

        with open(conf_path, "w") as f:
            f.write(f"""
mopherd_user = "root"
mopherd_group = "root"
hostname = "proxy.mopher.test"
acl_path = "{acl_path}"
listen_socket = "inet:{listen_port}@127.0.0.1"
backend_socket = "inet:{be.port}@127.0.0.1"
backend_tls = "{mode}"
backend_tls_ca = "{cert_path}"
backend_tls_sni = "localhost"
backend_tls_verify = 1
backend_proxy_protocol = 1
rdns_lookup = 0
control_socket = "unix:{ctrl_sock}"
""")
        with open(acl_path, "w") as f:
            f.write("eom accept\n")

        vg_log = os.path.join(tmpdir, f"vg_be_{mode}.log")
        cmd = valgrind_prefix(vg_log, enable_vg) + [MOPHERD, "-f", "-c", conf_path]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            wait_for_tcp_port(listen_port, proc, timeout=(30.0 if enable_vg else 10.0))
            with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
                smtp.ehlo("betls.test")
                smtp.sendmail(
                    "alice@example.com",
                    ["bob@example.org"],
                    f"Subject: Backend {mode}\r\n\r\nTLS to backend.\r\n",
                )
            assert len(be.messages) == 1
            msg = be.messages[0]
            assert msg["tls"] is True, f"Backend connection was not TLS for mode={mode}"
            assert msg["proxy"] and msg["proxy"].startswith("PROXY TCP4 127.0.0.1 127.0.0.1 "), (
                f"Unexpected PROXY v1 header: {msg['proxy']!r}"
            )
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=20)
            assert proc.returncode == 0, f"mopherd exited {proc.returncode}:\n{out}\n{err}"
            if enable_vg:
                check_valgrind_log(vg_log, f"backend_tls={mode}")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate(timeout=5)
            be.close()


def test_hitlist_shared_table_cleanup_and_dump(tmpdir, enable_vg):
    """Verify paired hitlists sharing an aliased SQL table survive janitor cleanup and mopherctl dump."""
    log("Testing paired hitlists with aliased SQL table (janitor expire + mopherctl dump)...")
    be = MockBackendMTA(allow_xforward=False)
    listen_port = get_free_port()
    conf_path = os.path.join(tmpdir, "hitlist_alias.conf")
    acl_path = os.path.join(tmpdir, "hitlist_alias.acl")
    ctrl_sock = os.path.join(tmpdir, "ctrl_hitlist_alias.sock")
    db_path = os.path.join(tmpdir, "hitlist_alias.sqlite3")

    with open(conf_path, "w") as f:
        f.write(f"""
mopherd_user = "root"
mopherd_group = "root"
hostname = "proxy.mopher.test"
acl_path = "{acl_path}"
listen_socket = "inet:{listen_port}@127.0.0.1"
backend_socket = "inet:{be.port}@127.0.0.1"
rdns_lookup = 0
control_socket = "unix:{ctrl_sock}"
cleanup_interval = 1

default_database = {{
    driver = "sqlite3",
    path = "{db_path}"
}}

hitlist[rcpt_dkim_seen] = {{
    keys         = ( "envrcpt_addr", "envfrom_domain" ),
    table        = "rcpt_dkim",
    value_field  = "hits",
    expire_field = "expire",
    create       = 0,
    update       = 0,
    count        = 0,
    cleanup      = 0
}}
hitlist[rcpt_dkim_learn] = {{
    keys         = ( "envrcpt_addr", "envfrom_domain" ),
    table        = "rcpt_dkim",
    value_field  = "hits",
    expire_field = "expire",
    create       = 1,
    update       = 1,
    count        = 1,
    timeout      = 2,
    extend       = 1,
    cleanup      = 1
}}
""")

    with open(acl_path, "w") as f:
        f.write("""
eom envfrom_addr == "learn@example.com" set $seen = (rcpt_dkim_seen is null ? 0 : rcpt_dkim_seen)
eom envfrom_addr == "learn@example.com" set $learned = rcpt_dkim_learn
eom envfrom_addr == "learn@example.com" add header "X-Alias-Seen" value cast(STRING, $seen)
eom envfrom_addr == "learn@example.com" add header "X-Alias-Learned" value cast(STRING, $learned)
eom envfrom_addr == "check@example.com" set $seen = (rcpt_dkim_seen is null ? 0 : rcpt_dkim_seen)
eom envfrom_addr == "check@example.com" add header "X-Alias-Seen" value cast(STRING, $seen)
eom accept
""")

    vg_log = os.path.join(tmpdir, "vg_hitlist_alias.log")
    cmd = valgrind_prefix(vg_log, enable_vg) + [MOPHERD, "-f", "-c", conf_path]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_for_tcp_port(listen_port, proc, timeout=(30.0 if enable_vg else 10.0))

        # 1. First message: unseen -> learn inserts into SQL table "rcpt_dkim"
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("alias.test")
            smtp.sendmail(
                "learn@example.com",
                ["bob@example.org"],
                "Subject: Learn 1\r\n\r\nBody.\r\n",
            )
        m1 = be.messages[-1]["data"]
        assert b"X-Alias-Seen: 0\r\n" in m1, m1
        assert b"X-Alias-Learned: 1\r\n" in m1, m1

        # 2. Immediate read-only check sees the learned entry (hits == 1)
        with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
            smtp.ehlo("alias.test")
            smtp.sendmail(
                "check@example.com",
                ["bob@example.org"],
                "Subject: Check 1\r\n\r\nBody.\r\n",
            )
        m2 = be.messages[-1]["data"]
        assert b"X-Alias-Seen: 1\r\n" in m2, m2

        # 3. mopherctl dump on both aliased hitlist names exercises sql_db_walk()
        for tbl in ("rcpt_dkim_learn", "rcpt_dkim_seen"):
            res = run_cmd([MOPHERCTL, "-c", conf_path, "dump", tbl])
            assert res.returncode == 0, f"mopherctl dump {tbl} failed: {res.stderr}"
            assert "bob@example.org" in res.stdout and "example.com" in res.stdout, (
                f"Expected learned row in dump of {tbl}, got: {res.stdout!r}"
            )

        # 4. Wait for timeout=2s and janitor cleanup_interval=1s to expire the row.
        # Previously sql_db_expire queried "rcpt_dkim_learn" instead of "rcpt_dkim" and died.
        deadline = time.time() + (15.0 if enable_vg else 8.0)
        expired = False
        while time.time() < deadline:
            assert proc.poll() is None, "mopherd crashed during aliased hitlist janitor cleanup!"
            time.sleep(0.5)
            with smtplib.SMTP("127.0.0.1", listen_port, timeout=10) as smtp:
                smtp.ehlo("alias.test")
                smtp.sendmail(
                    "check@example.com",
                    ["bob@example.org"],
                    "Subject: Check Expire\r\n\r\nBody.\r\n",
                )
            if b"X-Alias-Seen: 0\r\n" in be.messages[-1]["data"]:
                expired = True
                break
        assert expired, "Janitor did not expire record from aliased hitlist table rcpt_dkim"

        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=20)
        assert proc.returncode == 0, f"mopherd exited {proc.returncode}:\n{out}\n{err}"
        if enable_vg:
            check_valgrind_log(vg_log, "hitlist_shared_table_cleanup_and_dump")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
        be.close()


def main():
    global VALGRIND_TOOL
    parser = argparse.ArgumentParser(description="mopher SMTP proxy integration test suite")
    parser.add_argument(
        "--valgrind",
        action="store_true",
        help="Run mopherd under hardened Valgrind profile and fail on any errors/leaks/leaked FDs",
    )
    parser.add_argument(
        "--valgrind-tool",
        choices=VG_SUPPORTED_TOOLS,
        default="memcheck",
        help="Valgrind tool to use with --valgrind (default: memcheck)",
    )
    args = parser.parse_args()
    VALGRIND_TOOL = args.valgrind_tool

    check_binary_hardening()
    with tempfile.TemporaryDirectory(prefix="mopher_int_") as tmpdir:
        cert_path, key_path = generate_test_certs(tmpdir)
        test_config_and_acl_cli(tmpdir, args.valgrind)
        test_live_proxy(tmpdir, cert_path, key_path, args.valgrind)
        test_backend_tls_and_proxy_proto(tmpdir, cert_path, key_path, args.valgrind)
        test_hitlist_shared_table_cleanup_and_dump(tmpdir, args.valgrind)

    log("ALL INTEGRATION TESTS PASSED!")


if __name__ == "__main__":
    main()
