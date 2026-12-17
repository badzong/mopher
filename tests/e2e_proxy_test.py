#!/usr/bin/env python3
"""
Comprehensive two-sided Python end-to-end test suite for the mopherd
standalone SMTP proxy.

Tests mopherd simultaneously from BOTH sides:
  - Client side (Sending MTA): raw TCP sockets, smtplib, SSL/STARTTLS, SMTPS,
    mTLS client certificates, pipelining, malformed/smuggling probes, abrupt
    disconnects, and concurrent multi-threaded load.
  - Backend side (Receiving MTA): RecordingBackendMTA inspecting every TCP
    connection, HAProxy PROXY v1 line, TLS/STARTTLS handshake, XFORWARD line,
    ordered SMTP command transcript, envelope mutations (add rcpt / RSET+replay),
    header/body wire integrity, dot-stuffing, and fault injection (unknown user,
    MAIL FROM reject, DATA reject, EOM reject, idle drop, mid-DATA drop,
    untrusted TLS cert, unreachable failover).

Usage:
    python3 tests/e2e_proxy_test.py [-v] [--valgrind]
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import smtplib
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from valgrind_profile import (
    SUPPORTED_TOOLS as VG_SUPPORTED_TOOLS,
    build_valgrind_cmd,
    check_valgrind_log,
)

MOPHERD = "/usr/sbin/mopherd"
MOPHERCTL = "/usr/sbin/mopherctl"
ENABLE_VALGRIND = False
VALGRIND_TOOL = "memcheck"


def run_cmd(cmd, check=True, timeout=60):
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


def generate_pki(tmpdir):
    """
    Generate a mini CA + server cert (CN=localhost, SAN=DNS:localhost,IP:127.0.0.1)
    + client cert (CN=client.mopher.test) + an unrelated untrusted self-signed cert.
    """
    pki = {}
    ca_key = os.path.join(tmpdir, "ca.key")
    ca_crt = os.path.join(tmpdir, "ca.crt")
    run_cmd([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", ca_key, "-out", ca_crt,
        "-days", "1", "-nodes", "-subj", "/CN=Mopher Test CA",
    ])
    pki["ca_crt"] = ca_crt

    # Server cert signed by CA
    srv_key = os.path.join(tmpdir, "srv.key")
    srv_csr = os.path.join(tmpdir, "srv.csr")
    srv_crt = os.path.join(tmpdir, "srv.crt")
    srv_ext = os.path.join(tmpdir, "srv.ext")
    with open(srv_ext, "w") as f:
        f.write("subjectAltName=DNS:localhost,IP:127.0.0.1\n"
                "extendedKeyUsage=serverAuth\n")
    run_cmd([
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", srv_key, "-out", srv_csr, "-subj", "/CN=localhost",
    ])
    run_cmd([
        "openssl", "x509", "-req", "-in", srv_csr,
        "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
        "-out", srv_crt, "-days", "1", "-extfile", srv_ext,
    ])
    pki["srv_crt"] = srv_crt
    pki["srv_key"] = srv_key

    # Client cert signed by CA (for mTLS tests)
    cli_key = os.path.join(tmpdir, "cli.key")
    cli_csr = os.path.join(tmpdir, "cli.csr")
    cli_crt = os.path.join(tmpdir, "cli.crt")
    cli_ext = os.path.join(tmpdir, "cli.ext")
    with open(cli_ext, "w") as f:
        f.write("extendedKeyUsage=clientAuth\n")
    run_cmd([
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", cli_key, "-out", cli_csr, "-subj", "/CN=client.mopher.test",
    ])
    run_cmd([
        "openssl", "x509", "-req", "-in", cli_csr,
        "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
        "-out", cli_crt, "-days", "1", "-extfile", cli_ext,
    ])
    pki["cli_crt"] = cli_crt
    pki["cli_key"] = cli_key

    # Untrusted self-signed cert (not signed by CA)
    bad_key = os.path.join(tmpdir, "bad.key")
    bad_crt = os.path.join(tmpdir, "bad.crt")
    run_cmd([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", bad_key, "-out", bad_crt,
        "-days", "1", "-nodes", "-subj", "/CN=evil.invalid",
    ])
    pki["bad_crt"] = bad_crt
    pki["bad_key"] = bad_key

    # CA-signed cert for the WRONG hostname (for MX/backend redirection testing)
    wrong_key = os.path.join(tmpdir, "wrong.key")
    wrong_csr = os.path.join(tmpdir, "wrong.csr")
    wrong_crt = os.path.join(tmpdir, "wrong.crt")
    wrong_ext = os.path.join(tmpdir, "wrong.ext")
    with open(wrong_ext, "w") as f:
        f.write("subjectAltName=DNS:wrong-host.invalid\n"
                "extendedKeyUsage=serverAuth\n")
    run_cmd([
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", wrong_key, "-out", wrong_csr, "-subj", "/CN=wrong-host.invalid",
    ])
    run_cmd([
        "openssl", "x509", "-req", "-in", wrong_csr,
        "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
        "-out", wrong_crt, "-days", "1", "-extfile", wrong_ext,
    ])
    pki["wrong_crt"] = wrong_crt
    pki["wrong_key"] = wrong_key

    return pki


class RecordingBackendMTA:
    """
    Full-featured receiving MTA recording every connection, command, TLS state,
    SNI, PROXY/XFORWARD metadata, and delivered message, with programmable fault injection.
    """

    def __init__(self, cert_path=None, key_path=None,
                 implicit_tls=False, allow_starttls=False,
                 expect_proxy=False, allow_xforward=True,
                 bind_host="127.0.0.1", ipv6=False):
        self.stop_evt = threading.Event()
        self.lock = threading.Lock()
        self.connections = []   # list of per-connection trace dicts
        self.messages = []      # list of delivered message dicts

        # Fault injection & interop simulation knobs
        self.reject_rcpts = {}          # lower(addr) -> (code, text)
        self.reject_mail_from = {}      # lower(addr) -> (code, text)
        self.reject_data_cmd = None     # (code, text) or None
        self.reject_eom_fn = None       # callable(raw_msg) -> (code, text) or None
        self.drop_next_after_rcpt = 0   # countdown of connections to drop after RCPT
        self.drop_next_mid_data = False
        self.reject_ehlo = False        # return 500 to EHLO (force HELO fallback)
        self.reject_starttls_reply = None  # e.g. (454, "4.7.0 TLS not available")
        self.multiline_replies = False  # emit multiline 220/250/4xx/5xx replies
        self.advertise_smtputf8 = True  # if False, reject MAIL FROM ... SMTPUTF8 with 550 5.6.7
        self.raw_banner_override = None  # raw bytes sent instead of 220 banner (Attack #04)
        self.infinite_multiline_rcpt = False  # send 200 continuation lines on RCPT (Attack #04)

        self.implicit_tls = implicit_tls
        self.allow_starttls = allow_starttls
        self.expect_proxy = expect_proxy
        self.allow_xforward = allow_xforward

        self.ssl_ctx = None
        if cert_path and key_path and (implicit_tls or allow_starttls):
            self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ssl_ctx.load_cert_chain(cert_path, key_path)
            self.ssl_ctx.sni_callback = self._on_sni

        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        self.srv = socket.socket(family, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((bind_host, 0))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(64)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    @staticmethod
    def _on_sni(ssl_sock, server_name, ssl_ctx):
        ssl_sock._recorded_sni = server_name
        return None

    def reset_records(self):
        with self.lock:
            self.connections.clear()
            self.messages.clear()

    @property
    def conn_count(self):
        with self.lock:
            return len(self.connections)

    def _readline(self, sock, buf):
        while b"\n" not in buf:
            chunk = sock.recv(8192)
            if not chunk:
                return None, buf
            buf += chunk
        line, buf = buf.split(b"\n", 1)
        if line.endswith(b"\r"):
            line = line[:-1]
        return line, buf

    def _send_reply(self, conn, code, text):
        if self.multiline_replies:
            conn.sendall(f"{code}-backend.mopher.test detail line 1\r\n{code} {text}\r\n".encode())
        else:
            conn.sendall(f"{code} {text}\r\n".encode())

    def _handle(self, raw_conn):
        rec = {
            "proxy_v1": None,
            "xforward": None,
            "tls": False,
            "tls_version": None,
            "sni": None,
            "ehlo_hosts": [],
            "commands": [],
            "rset_count": 0,
            "data_count": 0,
            "transactions": [],
        }
        with self.lock:
            self.connections.append(rec)

        conn = raw_conn
        conn.settimeout(15.0)
        buf = b""
        cur_from = None
        cur_from_params = ""
        cur_rcpts = []

        try:
            if self.expect_proxy:
                line, buf = self._readline(conn, buf)
                if line is None:
                    return
                rec["proxy_v1"] = line.decode("ascii", errors="replace")

            if self.implicit_tls:
                conn = self.ssl_ctx.wrap_socket(conn, server_side=True)
                rec["tls"] = True
                rec["tls_version"] = conn.version()
                rec["sni"] = getattr(conn, "_recorded_sni", None)

            if self.raw_banner_override is not None:
                conn.sendall(self.raw_banner_override)
            else:
                self._send_reply(conn, 220, "backend.mopher.test ESMTP")

            while True:
                line, buf = self._readline(conn, buf)
                if line is None:
                    break
                text = line.decode("utf-8", errors="replace")
                upper = text.upper()
                verb = upper.split(" ", 1)[0]
                rec["commands"].append((verb, text))

                if upper.startswith("EHLO "):
                    rec["ehlo_hosts"].append(text[5:].strip())
                    if self.reject_ehlo:
                        self._send_reply(conn, 500, "5.5.1 EHLO not implemented")
                        continue
                    caps = ["250-backend.mopher.test"]
                    if self.allow_starttls and not rec["tls"]:
                        caps.append("250-STARTTLS")
                    if self.allow_xforward:
                        caps.append("250-XFORWARD NAME ADDR PROTO HELO IDENT SOURCE")
                    if self.advertise_smtputf8:
                        caps.append("250-SMTPUTF8")
                    caps.append("250 8BITMIME")
                    conn.sendall(("\r\n".join(caps) + "\r\n").encode())
                elif upper.startswith("HELO "):
                    rec["ehlo_hosts"].append(text[5:].strip())
                    self._send_reply(conn, 250, "backend.mopher.test")
                elif upper == "STARTTLS" and self.allow_starttls and not rec["tls"]:
                    if self.reject_starttls_reply:
                        c, t = self.reject_starttls_reply
                        self._send_reply(conn, c, t)
                        continue
                    conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                    conn = self.ssl_ctx.wrap_socket(conn, server_side=True)
                    rec["tls"] = True
                    rec["tls_version"] = conn.version()
                    rec["sni"] = getattr(conn, "_recorded_sni", None)
                    buf = b""
                elif upper.startswith("XFORWARD "):
                    rec["xforward"] = text
                    self._send_reply(conn, 250, "2.0.0 Ok")
                elif upper.startswith("MAIL FROM:"):
                    m = re.match(r"MAIL FROM:<([^>]*)>(.*)", text, re.I)
                    addr = m.group(1) if m else ""
                    params = m.group(2).strip() if m else ""
                    if not self.advertise_smtputf8 and "SMTPUTF8" in params.upper():
                        self._send_reply(conn, 550, "5.6.7 SMTPUTF8 is not supported")
                        cur_from = None
                        cur_rcpts = []
                        continue
                    rej = self.reject_mail_from.get(addr.lower())
                    if rej:
                        self._send_reply(conn, rej[0], rej[1])
                        cur_from = None
                        cur_rcpts = []
                    else:
                        cur_from = addr
                        cur_from_params = params
                        cur_rcpts = []
                        self._send_reply(conn, 250, "2.1.0 Ok")
                elif upper.startswith("RCPT TO:"):
                    if self.infinite_multiline_rcpt:
                        for idx in range(200):
                            conn.sendall(f"250-flood line {idx}\r\n".encode())
                        conn.sendall(b"250 2.1.5 Ok\r\n")
                        continue
                    m = re.match(r"RCPT TO:<([^>]*)>(.*)", text, re.I)
                    addr = m.group(1) if m else ""
                    params = m.group(2).strip() if m else ""
                    rej = self.reject_rcpts.get(addr.lower())
                    if rej:
                        self._send_reply(conn, rej[0], rej[1])
                    else:
                        cur_rcpts.append((addr, params))
                        self._send_reply(conn, 250, "2.1.5 Ok")
                        drop_now = False
                        with self.lock:
                            if self.drop_next_after_rcpt > 0:
                                self.drop_next_after_rcpt -= 1
                                drop_now = True
                        if drop_now:
                            break
                elif upper == "RSET":
                    rec["rset_count"] += 1
                    cur_from = None
                    cur_from_params = ""
                    cur_rcpts = []
                    self._send_reply(conn, 250, "2.0.0 Ok")
                elif upper == "DATA":
                    rec["data_count"] += 1
                    if self.reject_data_cmd:
                        c, t = self.reject_data_cmd
                        self._send_reply(conn, c, t)
                        continue
                    conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    raw_lines = []
                    unstuffed_lines = []
                    drop_mid = False
                    with self.lock:
                        if self.drop_next_mid_data:
                            self.drop_next_mid_data = False
                            drop_mid = True
                    while True:
                        dline, buf = self._readline(conn, buf)
                        if dline is None:
                            return
                        if drop_mid and len(raw_lines) >= 1:
                            return
                        if dline == b".":
                            break
                        raw_lines.append(dline)
                        if dline.startswith(b".."):
                            unstuffed_lines.append(dline[1:])
                        else:
                            unstuffed_lines.append(dline)

                    raw_msg = b"\r\n".join(unstuffed_lines) + b"\r\n"
                    rej = self.reject_eom_fn(raw_msg) if self.reject_eom_fn else None
                    if rej:
                        self._send_reply(conn, rej[0], rej[1])
                    else:
                        hdr_part, _, body_part = raw_msg.partition(b"\r\n\r\n")
                        with self.lock:
                            qid = f"E2EQ{len(self.messages) + 1:05d}"
                            msg_rec = {
                                "qid": qid,
                                "from": cur_from,
                                "from_params": cur_from_params,
                                "rcpts": [r[0] for r in cur_rcpts],
                                "rcpt_params": list(cur_rcpts),
                                "raw": raw_msg,
                                "headers_raw": hdr_part,
                                "body_raw": body_part,
                                "proxy_v1": rec["proxy_v1"],
                                "xforward": rec["xforward"],
                                "tls": rec["tls"],
                                "tls_version": rec["tls_version"],
                                "sni": rec["sni"],
                                "rset_count": rec["rset_count"],
                            }
                            self.messages.append(msg_rec)
                            rec["transactions"].append(msg_rec)
                        self._send_reply(conn, 250, f"2.0.0 Ok: queued as {qid}")
                    cur_from = None
                    cur_from_params = ""
                    cur_rcpts = []
                elif upper == "QUIT":
                    self._send_reply(conn, 221, "2.0.0 Bye")
                    break
                else:
                    self._send_reply(conn, 502, "5.5.1 Unknown command")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop(self):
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


class RawSMTPClient:
    """Low-level SMTP/TLS client for precise wire-level client-side assertions."""

    def __init__(self, port, implicit_tls=False, ssl_ctx=None, timeout=10.0,
                 host="127.0.0.1", source_address=None):
        raw = socket.create_connection(
            (host, port), timeout=timeout, source_address=source_address
        )
        raw.settimeout(timeout)
        if implicit_tls:
            self.sock = ssl_ctx.wrap_socket(raw, server_hostname="localhost")
        else:
            self.sock = raw
        self.buf = b""

    def read_reply(self):
        lines = []
        code = 0
        while True:
            while b"\n" not in self.buf:
                chunk = self.sock.recv(8192)
                if not chunk:
                    return code, lines
                self.buf += chunk
            line, self.buf = self.buf.split(b"\n", 1)
            text = line.rstrip(b"\r").decode("utf-8", errors="replace")
            lines.append(text)
            if len(text) >= 3 and text[:3].isdigit():
                code = int(text[:3])
            if len(text) < 4 or text[3] != "-":
                return code, lines

    def send_raw(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.sock.sendall(data)

    def cmd(self, line):
        self.send_raw(line + "\r\n")
        return self.read_reply()

    def starttls(self, ssl_ctx):
        code, lines = self.cmd("STARTTLS")
        assert code == 220, f"STARTTLS failed: {code} {lines}"
        self.sock = ssl_ctx.wrap_socket(self.sock, server_hostname="localhost")
        self.buf = b""
        return code, lines

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class MopherProxyHarness:
    """Manages a live mopherd instance with isolated temp config/spool/Valgrind log."""

    def __init__(self, tmpdir, name, conf_body, acl_body=None,
                 listen_port=None, smtps_port=None, listen_host="127.0.0.1",
                 rdns_lookup=0, acl_path=None, log_level=None):
        self.tmpdir = tmpdir
        self.name = name
        self.listen_port = listen_port
        self.smtps_port = smtps_port
        self.listen_host = listen_host
        self.log_level = log_level
        self.spool_dir = os.path.join(tmpdir, f"spool_{name}")
        os.makedirs(self.spool_dir, exist_ok=True)
        self.ctrl_sock = os.path.join(tmpdir, f"ctrl_{name}.sock")
        self.conf_path = os.path.join(tmpdir, f"{name}.conf")
        self.vg_log = os.path.join(tmpdir, f"vg_{name}.log")
        self.stdout_log = os.path.join(tmpdir, f"stdout_{name}.log")
        self.stderr_log = os.path.join(tmpdir, f"stderr_{name}.log")
        self._stdout_f = None
        self._stderr_f = None
        self.proc = None
        self.last_stdout = ""
        self.last_stderr = ""

        if acl_path is not None:
            self.acl_path = acl_path
        else:
            self.acl_path = os.path.join(tmpdir, f"{name}.acl")
            with open(self.acl_path, "w") as f:
                f.write(acl_body if acl_body is not None else "")
        with open(self.conf_path, "w") as f:
            f.write(
                f'mopherd_user = "root"\n'
                f'mopherd_group = "root"\n'
                f'hostname = "proxy.mopher.test"\n'
                f'daemon_name = "e2e-{name}"\n'
                f'acl_path = "{self.acl_path}"\n'
                f'control_socket = "unix:{self.ctrl_sock}"\n'
                f'spool_dir = "{self.spool_dir}"\n'
                f'rdns_lookup = {int(rdns_lookup)}\n'
                f'mopher_header = 1\n'
                + conf_body
            )

    def start(self):
        cmd = build_valgrind_cmd(self.vg_log, ENABLE_VALGRIND, tool=VALGRIND_TOOL)
        cmd.extend([MOPHERD, "-f", "-c", self.conf_path])
        if self.log_level is not None:
            cmd.extend(["-d", str(self.log_level)])

        self._stdout_f = open(self.stdout_log, "w+")
        self._stderr_f = open(self.stderr_log, "w+")
        self.proc = subprocess.Popen(
            cmd, stdout=self._stdout_f, stderr=self._stderr_f, text=True
        )

        ports = [p for p in (self.listen_port, self.smtps_port) if p]
        deadline = time.time() + (45.0 if ENABLE_VALGRIND else 10.0)
        for p in ports:
            while time.time() < deadline:
                if self.proc.poll() is not None:
                    out, err = self._collect_logs()
                    raise AssertionError(
                        f"mopherd ({self.name}) exited early ({self.proc.returncode})\n"
                        f"STDOUT:\n{out}\nSTDERR:\n{err}"
                    )
                try:
                    with socket.create_connection((self.listen_host, p), timeout=0.3):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise AssertionError(f"Timed out waiting for mopherd ({self.name}) port {p}")

    def _collect_logs(self):
        for f in (self._stdout_f, self._stderr_f):
            if f is not None:
                try:
                    f.flush()
                    f.close()
                except OSError:
                    pass
        self._stdout_f = None
        self._stderr_f = None
        out = ""
        err = ""
        if os.path.exists(self.stdout_log):
            with open(self.stdout_log, "r", errors="replace") as f:
                out = f.read()
        if os.path.exists(self.stderr_log):
            with open(self.stderr_log, "r", errors="replace") as f:
                err = f.read()
        self.last_stdout = out
        self.last_stderr = err
        return out, err

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
                out, err = self._collect_logs()
                raise AssertionError(
                    f"mopherd ({self.name}) hung on SIGTERM\nSTDOUT:\n{out}\nSTDERR:\n{err}"
                )
            out, err = self._collect_logs()
            if self.proc.returncode != 0:
                vg = ""
                if ENABLE_VALGRIND and os.path.exists(self.vg_log):
                    with open(self.vg_log, "r", errors="replace") as f:
                        vg = "\nVALGRIND:\n" + f.read()
                raise AssertionError(
                    f"mopherd ({self.name}) exited {self.proc.returncode}\n"
                    f"STDOUT:\n{out}\nSTDERR:\n{err}{vg}"
                )
            if ENABLE_VALGRIND and os.path.exists(self.vg_log):
                check_valgrind_log(self.vg_log, self.name, tool=VALGRIND_TOOL)
        else:
            self._collect_logs()
        self.proc = None


# =============================================================================
# Suite 1: Core Two-Sided Protocol, Lazy Backend, Stage Rejects, Mutations, Spool
# =============================================================================

class TestProxyCoreTwoSided(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_core_")
        cls.pki = generate_pki(cls.tmp.name)
        cls.backend = RecordingBackendMTA(allow_xforward=True)
        cls.listen_port = get_free_port()
        cls.smtps_port = get_free_port()

        conf = f"""
listen_socket = "inet:{cls.listen_port}@127.0.0.1"
smtps_socket = "inet:{cls.smtps_port}@127.0.0.1"
backend_socket = "inet:{cls.backend.port}@127.0.0.1"
backend_xforward = 1
tls_cert = "{cls.pki['srv_crt']}"
tls_key = "{cls.pki['srv_key']}"
tls_ca = "{cls.pki['ca_crt']}"
tls_verify_client = 1
message_memory_limit = 2048
message_max_size = 262144
max_connections = 64
max_connections_per_ip = 32
tarpit_progress_interval = 1
"""
        acl = """
helo helo == "reject-helo.bad" reject reply "550" xcode "5.7.1" message "Bad HELO rejected"
helo continue

unknown unknown_command == "REJECTME" reject reply "550" xcode "5.5.0" message "Blocked unknown cmd"
unknown continue

envfrom envfrom_addr == "reject-from@bad.test" reject reply "550" xcode "5.7.1" message "Sender blocked"
envfrom envfrom_addr == "tarpit-abort@test" tarpit 8s
envfrom envfrom_addr == "tarpit-short@test" tarpit 1s
envfrom continue

envrcpt envrcpt_addr == "mopher-block@example.org" reject reply "550" xcode "5.7.1" message "Blocked by mopher envrcpt"
envrcpt continue

data envrcpt_addr == "reject-data@example.org" reject reply "554" xcode "5.7.1" message "Rejected at DATA"
data continue

header header_name == "X-Reject-Header" reject reply "550" xcode "5.7.1" message "Bad header"
header continue

eoh subject == "REJECT-EOH" reject reply "550" xcode "5.7.1" message "Rejected at EOH"
eoh continue

body envrcpt_addr == "reject-body@example.org" reject reply "550" xcode "5.7.1" message "Rejected at BODY"
body continue

eom envrcpt_addr == "reject-eom@example.org" reject reply "550" xcode "5.7.1" message "Rejected at EOM"
eom envrcpt_addr == "discard@example.org" discard
eom envrcpt_addr == "add-rcpt-only@example.org" add rcpt "cc-added@example.org"
eom envrcpt_addr == "rewrite-env@example.org" change from "new-from@mopher.test"
eom envrcpt_addr == "rewrite-env@example.org" add rcpt "final-rcpt@example.org"
eom envrcpt_addr == "rewrite-env@example.org" delete rcpt "<rewrite-env@example.org>"
eom envrcpt_addr == "replace-body@example.org" change body "Completely replaced body.\r\n"
eom envrcpt_addr == "hdr-ops@example.org" insert header "X-Inserted-Top" value "top0" index 0
eom envrcpt_addr == "hdr-ops@example.org" change header "X-Dup" value "SECOND-MOD" index 2
eom envrcpt_addr == "hdr-ops@example.org" delete header "X-Dup"
eom envrcpt_addr == "hdr-ops@example.org" add header "X-Added-End" value "tail"
eom add header "X-Proxy-Proto" value protocol
eom add header "X-Proxy-Daemon" value daemon_name
eom add header "X-Proxy-Tarpit" value cast(STRING, tarpit_delayed)
eom tls_active == 1 add header "X-TLS-Ver" value tls_version
eom tls_active == 1 add header "X-TLS-Verify" value tls_verify
eom !(tls_cert_subject is null) add header "X-TLS-Subj" value tls_cert_subject
eom accept
"""
        cls.harness = MopherProxyHarness(
            cls.tmp.name, "core", conf, acl,
            listen_port=cls.listen_port, smtps_port=cls.smtps_port,
        )
        cls.harness.start()

    @classmethod
    def tearDownClass(cls):
        cls.harness.stop()
        cls.backend.close()
        cls.tmp.cleanup()

    def setUp(self):
        self.backend.reset_records()
        self.backend.reject_rcpts.clear()
        self.backend.reject_mail_from.clear()
        self.backend.reject_data_cmd = None
        self.backend.reject_eom_fn = None
        self.backend.drop_next_after_rcpt = 0
        self.backend.drop_next_mid_data = False

    def test_01_early_rejects_never_contact_backend(self):
        """Rejects at HELO, UNKNOWN, MAIL FROM, and mopher ENV-RCPT must make 0 backend connections."""
        cli = RawSMTPClient(self.listen_port)
        try:
            code, _ = cli.read_reply()
            self.assertEqual(code, 220)

            # HELO reject
            code, lines = cli.cmd("EHLO reject-helo.bad")
            self.assertEqual(code, 550)
            self.assertIn("Bad HELO rejected", lines[0])

            # Good EHLO
            code, _ = cli.cmd("EHLO good.client")
            self.assertEqual(code, 250)

            # UNKNOWN command default 502 and ACL 550
            code, _ = cli.cmd("BOGUSCMD arg")
            self.assertEqual(code, 502)
            code, lines = cli.cmd("REJECTME")
            self.assertEqual(code, 550)
            self.assertIn("Blocked unknown cmd", lines[0])

            # MAIL FROM reject
            code, lines = cli.cmd("MAIL FROM:<reject-from@bad.test>")
            self.assertEqual(code, 550)
            self.assertIn("Sender blocked", lines[0])

            # Good MAIL FROM, then mopher-rejected RCPT TO
            code, _ = cli.cmd("MAIL FROM:<ok@good.test>")
            self.assertEqual(code, 250)
            code, lines = cli.cmd("RCPT TO:<mopher-block@example.org>")
            self.assertEqual(code, 550)
            self.assertIn("Blocked by mopher envrcpt", lines[0])

            cli.cmd("QUIT")
        finally:
            cli.close()

        # Backend side assertion: ZERO connections ever opened!
        self.assertEqual(self.backend.conn_count, 0)
        self.assertEqual(len(self.backend.messages), 0)

    def test_02_mixed_live_rcpt_validation_both_sides(self):
        """Mix of mopher-rejected, backend-550, backend-452, and valid recipients in one tx."""
        self.backend.reject_rcpts["unknown@example.org"] = (550, "5.1.1 User unknown")
        self.backend.reject_rcpts["full@example.org"] = (452, "4.2.2 Mailbox full")

        cli = RawSMTPClient(self.listen_port)
        try:
            self.assertEqual(cli.read_reply()[0], 220)
            self.assertEqual(cli.cmd("EHLO mixed.client")[0], 250)
            self.assertEqual(cli.cmd("MAIL FROM:<sender@example.com> BODY=8BITMIME SMTPUTF8")[0], 250)

            # 1. Blocked by mopher -> backend must never see this recipient
            c, l = cli.cmd("RCPT TO:<mopher-block@example.org>")
            self.assertEqual(c, 550)
            self.assertEqual(self.backend.conn_count, 0)

            # 2. First allowed by mopher -> triggers backend connect, rejected 550 by backend
            c, l = cli.cmd("RCPT TO:<unknown@example.org>")
            self.assertEqual(c, 550)
            self.assertIn("User unknown", l[0])
            self.assertEqual(self.backend.conn_count, 1)

            # 3. Tempfailed 452 by backend on same connection
            c, l = cli.cmd("RCPT TO:<full@example.org>")
            self.assertEqual(c, 452)
            self.assertIn("Mailbox full", l[0])

            # 4 & 5. Accepted by backend with ESMTP params preserved
            self.assertEqual(cli.cmd("RCPT TO:<alice@example.org> NOTIFY=FAILURE")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<bob@example.org>")[0], 250)

            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("From: sender@example.com\r\nSubject: Mixed\r\n\r\nHello\r\n.\r\n")
            c, l = cli.read_reply()
            self.assertEqual(c, 250)
            self.assertIn("E2EQ00001", l[0])
            cli.cmd("QUIT")
        finally:
            cli.close()

        # Backend side verification
        self.assertEqual(self.backend.conn_count, 1)
        self.assertEqual(len(self.backend.messages), 1)
        be_conn = self.backend.connections[0]
        rcpt_cmds = [line for verb, line in be_conn["commands"] if verb == "RCPT"]
        self.assertFalse(any("mopher-block" in r for r in rcpt_cmds))
        self.assertEqual(len(rcpt_cmds), 4)

        msg = self.backend.messages[0]
        self.assertEqual(msg["from"], "sender@example.com")
        self.assertIn("BODY=8BITMIME", msg["from_params"])
        self.assertIn("SMTPUTF8", msg["from_params"])
        self.assertEqual(msg["rcpts"], ["alice@example.org", "bob@example.org"])
        self.assertEqual(msg["rcpt_params"][0], ("alice@example.org", "NOTIFY=FAILURE"))
        self.assertIn("ADDR=127.0.0.1", msg["xforward"])

    def test_03_backend_mail_from_rejection_at_first_rcpt(self):
        """Backend MAIL FROM rejection is relayed cleanly at first RCPT TO; no DATA."""
        self.backend.reject_mail_from["be-bad@example.com"] = (550, "5.1.8 Bad sender domain")

        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO client.test")
            # Mopher accepts MAIL FROM lazily
            self.assertEqual(cli.cmd("MAIL FROM:<be-bad@example.com>")[0], 250)
            # First RCPT TO replays MAIL FROM to backend -> backend rejects MAIL FROM
            c, l = cli.cmd("RCPT TO:<alice@example.org>")
            self.assertEqual(c, 550)
            self.assertIn("Bad sender domain", l[0])
            # Subsequent RCPT TO in same failed tx also returns the error cleanly
            c2, _ = cli.cmd("RCPT TO:<bob@example.org>")
            self.assertEqual(c2, 550)
            cli.cmd("QUIT")
        finally:
            cli.close()

        self.assertEqual(self.backend.conn_count, 1)
        self.assertEqual(self.backend.connections[0]["data_count"], 0)
        self.assertEqual(len(self.backend.messages), 0)

    def test_04_stage_rejects_and_discard_never_send_data_to_backend(self):
        """Rejects at DATA, HEADER, EOH, BODY, EOM and DISCARD must NEVER send DATA to backend."""
        cases = [
            ("reject-data@example.org", "Subject: X\r\n\r\nBody\r\n", 554, "Rejected at DATA", True),
            ("ok@example.org", "X-Reject-Header: boom\r\nSubject: X\r\n\r\nBody\r\n", 550, "Bad header", False),
            ("ok@example.org", "Subject: REJECT-EOH\r\n\r\nBody\r\n", 550, "Rejected at EOH", False),
            ("reject-body@example.org", "Subject: X\r\n\r\nBody\r\n", 550, "Rejected at BODY", False),
            ("reject-eom@example.org", "Subject: X\r\n\r\nBody\r\n", 550, "Rejected at EOM", False),
            ("discard@example.org", "Subject: X\r\n\r\nDrop silently\r\n", 250, "Ok", False),
        ]

        for rcpt, payload, exp_code, exp_text, reject_before_354 in cases:
            self.backend.reset_records()
            cli = RawSMTPClient(self.listen_port)
            try:
                cli.read_reply()
                cli.cmd("EHLO stage.test")
                self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                self.assertEqual(cli.cmd(f"RCPT TO:<{rcpt}>")[0], 250)
                c, l = cli.cmd("DATA")
                if reject_before_354:
                    self.assertEqual(c, exp_code)
                    self.assertIn(exp_text, l[0])
                else:
                    self.assertEqual(c, 354)
                    cli.send_raw(payload + ".\r\n")
                    c, l = cli.read_reply()
                    self.assertEqual(c, exp_code, f"Stage case {rcpt}: got {c} {l}")
                    self.assertIn(exp_text, l[0])
                cli.cmd("QUIT")
            finally:
                cli.close()

            # Backend saw RCPT TO, but NEVER received DATA or any message
            self.assertEqual(self.backend.conn_count, 1)
            self.assertEqual(self.backend.connections[0]["data_count"], 0, f"Backend got DATA for {rcpt}!")
            self.assertEqual(len(self.backend.messages), 0)
            self.assertEqual(os.listdir(self.harness.spool_dir), [])

    def test_05_eom_envelope_and_content_mutations_both_sides(self):
        """Verify add_rcpt (no RSET), change_from+del_rcpt (with RSET), header ops, and body replace."""
        # A. add_rcpt only: must append RCPT TO WITHOUT sending RSET to backend
        with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=10) as smtp:
            smtp.ehlo("addrcpt.test")
            smtp.sendmail("a@example.com", ["add-rcpt-only@example.org"],
                          "Subject: AddRcpt\r\n\r\nBody\r\n")
        self.assertEqual(len(self.backend.messages), 1)
        m = self.backend.messages[-1]
        self.assertEqual(m["rset_count"], 0, "add_rcpt alone should NOT trigger RSET")
        self.assertEqual(m["rcpts"], ["add-rcpt-only@example.org", "cc-added@example.org"])

        # B. change_from + add_rcpt + del_rcpt: must RSET and replay modified envelope
        with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=10) as smtp:
            smtp.ehlo("rewrite.test")
            smtp.sendmail("orig@example.com", ["rewrite-env@example.org"],
                          "Subject: Rewrite\r\n\r\nBody\r\n")
        m = self.backend.messages[-1]
        self.assertEqual(m["rset_count"], 1, "change_from/del_rcpt must RSET and replay")
        self.assertEqual(m["from"], "new-from@mopher.test")
        self.assertEqual(m["rcpts"], ["final-rcpt@example.org"])

        # C. Header insert/change/delete/add ordering
        with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=10) as smtp:
            smtp.ehlo("hdrs.test")
            smtp.sendmail(
                "a@example.com", ["hdr-ops@example.org"],
                "X-Dup: first\r\nSubject: Hdrs\r\nX-Dup: second\r\n\r\nBody\r\n",
            )
        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertTrue(hdrs.startswith("Received: from hdrs.test"))
        self.assertIn("X-Inserted-Top: top0\r\n", hdrs)
        self.assertNotIn("X-Dup: first", hdrs)
        self.assertIn("X-Dup: SECOND-MOD\r\n", hdrs)
        self.assertIn("X-Added-End: tail\r\n", hdrs)
        self.assertLess(hdrs.index("X-Inserted-Top"), hdrs.index("Subject: Hdrs"))
        self.assertLess(hdrs.index("Subject: Hdrs"), hdrs.index("X-Added-End"))

        # D. Replace body
        with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=10) as smtp:
            smtp.ehlo("body.test")
            smtp.sendmail("a@example.com", ["replace-body@example.org"],
                          "Subject: Body\r\n\r\nOld body text\r\n")
        self.assertEqual(self.backend.messages[-1]["body_raw"], b"Completely replaced body.\r\n")

    def test_06_multi_message_rset_and_client_abort_mid_data(self):
        """Multi-message connection with RSET + abrupt disconnect mid-DATA leaves backend clean."""
        # Multi-message on one client TCP connection: msg1 delivered, msg2 RSET, msg3 delivered
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO multi.test")
            # Msg 1
            self.assertEqual(cli.cmd("MAIL FROM:<m1@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<r1@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: M1\r\n\r\nOne\r\n.\r\n")
            self.assertEqual(cli.read_reply()[0], 250)
            # Msg 2 aborted via RSET after RCPT TO
            self.assertEqual(cli.cmd("MAIL FROM:<m2@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<r2@example.org>")[0], 250)
            self.assertEqual(cli.cmd("RSET")[0], 250)
            # Msg 3 delivered cleanly
            self.assertEqual(cli.cmd("MAIL FROM:<m3@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<r3@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: M3\r\n\r\nThree\r\n.\r\n")
            self.assertEqual(cli.read_reply()[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()

        self.assertEqual(len(self.backend.messages), 2)
        self.assertEqual([m["from"] for m in self.backend.messages], ["m1@example.com", "m3@example.com"])

        # Abrupt hangup mid-DATA on a disk-spilled body -> backend gets NO DATA & spool is empty
        self.backend.reset_records()
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO abort.test")
            cli.cmd("MAIL FROM:<abort@example.com>")
            cli.cmd("RCPT TO:<r@example.org>")
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: Partial\r\n\r\n" + ("X" * 70 + "\r\n") * 60)
        finally:
            cli.close()
        time.sleep(0.2)
        self.assertEqual(len(self.backend.messages), 0)
        self.assertEqual(self.backend.connections[0]["data_count"], 0)
        self.assertEqual(os.listdir(self.harness.spool_dir), [])

    def test_07_disk_spill_dot_stuffing_and_size_limits(self):
        """Verify RAM vs disk-spill byte integrity, dot-stuffing, and SIZE/DATA limits."""
        # Small RAM message (< 2048 bytes) with leading dots
        small_body = b".one\r\n..two\r\n...three\r\nplain\r\n"
        with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=10) as smtp:
            smtp.ehlo("ram.test")
            smtp.sendmail("a@example.com", ["b@example.org"],
                          b"Subject: RAM\r\n\r\n" + small_body)
        self.assertEqual(self.backend.messages[-1]["body_raw"], small_body)

        # Large disk-spilled message (> 2048 bytes, ~64 KiB) with folded headers & dots
        lines = [f"Line-{i:04d}-" + ("Z" * 64) for i in range(800)]
        lines.insert(400, ".mid-dot-line")
        lines.insert(401, "..mid-double-dot")
        big_body = ("\r\n".join(lines) + "\r\n").encode("ascii")
        with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=15) as smtp:
            smtp.ehlo("disk.test")
            smtp.sendmail(
                "a@example.com", ["b@example.org"],
                b"Subject: Folded\r\n Subject Line\r\n\r\n" + big_body,
            )
        self.assertEqual(self.backend.messages[-1]["body_raw"], big_body)
        self.assertIn(b"Subject: Folded\r\n Subject Line\r\n", self.backend.messages[-1]["headers_raw"])
        self.assertEqual(os.listdir(self.harness.spool_dir), [])

        # Oversized DATA without SIZE param (> 262144 bytes) rejected with 552, backend never gets DATA
        self.backend.reset_records()
        huge_body = ("W" * 100 + "\r\n") * 3000  # ~306 KiB > 256 KiB
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO huge.test")
            self.assertEqual(cli.cmd("MAIL FROM:<a@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: TooBig\r\n\r\n" + huge_body + ".\r\n")
            c, l = cli.read_reply()
            self.assertEqual(c, 552, f"Expected 552 on oversized DATA, got {c} {l}")
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(self.backend.connections[0]["data_count"], 0)
        self.assertEqual(len(self.backend.messages), 0)
        self.assertEqual(os.listdir(self.harness.spool_dir), [])

    def test_08_backend_errors_idle_drop_and_mid_data_drop(self):
        """Backend DATA reject, EOM reject, idle drop recovery, and mid-DATA drop."""
        # A. Backend rejects DATA command with 451
        self.backend.reject_data_cmd = (451, "4.3.0 Backend DATA busy")
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO d.test")
            cli.cmd("MAIL FROM:<a@example.com>")
            cli.cmd("RCPT TO:<b@example.org>")
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: X\r\n\r\nBody\r\n.\r\n")
            c, l = cli.read_reply()
            self.assertEqual(c, 451)
            self.assertIn("Backend DATA busy", l[0])
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.backend.reject_data_cmd = None

        # B. Backend rejects at EOM with 554
        self.backend.reject_eom_fn = lambda raw: (554, "5.7.1 Backend policy reject")
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO eom.test")
            cli.cmd("MAIL FROM:<a@example.com>")
            cli.cmd("RCPT TO:<b@example.org>")
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: X\r\n\r\nBody\r\n.\r\n")
            c, l = cli.read_reply()
            self.assertEqual(c, 554)
            self.assertIn("Backend policy reject", l[0])
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.backend.reject_eom_fn = None

        # C. Backend drops idle connection after RCPT TO -> transparent reconnect + replay
        self.backend.reset_records()
        self.backend.drop_next_after_rcpt = 1
        with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=10) as smtp:
            smtp.ehlo("idledrop.test")
            smtp.sendmail("a@example.com", ["b@example.org"],
                          "Subject: Reconnect\r\n\r\nRecovered!\r\n")
        self.assertEqual(self.backend.conn_count, 2, "Expected reconnect after idle drop")
        self.assertEqual(len(self.backend.messages), 1)
        self.assertEqual(self.backend.messages[0]["body_raw"], b"Recovered!\r\n")

        # D. Backend drops mid-DATA transfer -> client receives 451 (NEVER 250!)
        self.backend.reset_records()
        self.backend.drop_next_mid_data = True
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO middrop.test")
            cli.cmd("MAIL FROM:<a@example.com>")
            cli.cmd("RCPT TO:<b@example.org>")
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: MidDrop\r\n\r\nLine1\r\nLine2\r\n.\r\n")
            c, _ = cli.read_reply()
            self.assertEqual(c, 451, f"Expected 451 on backend mid-DATA drop, got {c}")
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(len(self.backend.messages), 0)

    def test_09_client_starttls_rfc3207_reset_smtps_and_mtls(self):
        """Client STARTTLS (RFC 3207 reset), implicit SMTPS, and client mTLS cert symbols."""
        # A. STARTTLS with client cert + RFC 3207 pre-TLS MAIL FROM reset
        mtls_ctx = ssl.create_default_context(cafile=self.pki["ca_crt"])
        mtls_ctx.load_cert_chain(self.pki["cli_crt"], self.pki["cli_key"])

        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO pre-tls.test")
            # Start a tx BEFORE STARTTLS — RFC 3207 requires discarding it on STARTTLS
            self.assertEqual(cli.cmd("MAIL FROM:<pre@example.com>")[0], 250)
            cli.starttls(mtls_ctx)
            # RCPT TO without new MAIL FROM must fail 503 because pre-TLS state was cleared
            self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 503)
            self.assertEqual(cli.cmd("EHLO post-tls.test")[0], 250)
            self.assertEqual(cli.cmd("MAIL FROM:<tls@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: mTLS\r\n\r\nClient cert verified.\r\n.\r\n")
            self.assertEqual(cli.read_reply()[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()

        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-Proxy-Proto: ESMTPS\r\n", hdrs)
        self.assertIn("X-TLS-Ver: TLSv1.", hdrs)
        self.assertIn("X-TLS-Verify: OK\r\n", hdrs)
        self.assertIn("X-TLS-Subj: /CN=client.mopher.test\r\n", hdrs)

        # B. Implicit SMTPS without client cert -> tls_verify == NONE
        no_cert_ctx = ssl.create_default_context(cafile=self.pki["ca_crt"])
        cli = RawSMTPClient(self.smtps_port, implicit_tls=True, ssl_ctx=no_cert_ctx)
        try:
            self.assertEqual(cli.read_reply()[0], 220)
            self.assertEqual(cli.cmd("EHLO smtps.test")[0], 250)
            self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: SMTPS\r\n\r\nImplicit.\r\n.\r\n")
            self.assertEqual(cli.read_reply()[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()
        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-Proxy-Proto: ESMTPS\r\n", hdrs)
        self.assertIn("X-TLS-Verify: NONE\r\n", hdrs)
        self.assertNotIn("X-TLS-Subj:", hdrs)

    def test_10_tarpit_delay_and_early_disconnect_abort(self):
        """Tarpit delays delivery and records tarpit_delayed; client hangup aborts tarpit early."""
        t0 = time.monotonic()
        with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=10) as smtp:
            smtp.ehlo("tarpit.test")
            smtp.sendmail("tarpit-short@test", ["b@example.org"],
                          "Subject: Tarpit\r\n\r\nDelayed.\r\n")
        elapsed = time.monotonic() - t0
        self.assertGreaterEqual(elapsed, 0.9)
        self.assertIn(b"X-Proxy-Tarpit: 1\r\n", self.backend.messages[-1]["headers_raw"])

        # Early client disconnect during 8s tarpit must abort quickly with 0 backend conns
        self.backend.reset_records()
        cli = RawSMTPClient(self.listen_port)
        cli.read_reply()
        cli.cmd("EHLO abort-tarpit.test")
        cli.send_raw("MAIL FROM:<tarpit-abort@test>\r\n")
        time.sleep(0.2)
        cli.close()
        time.sleep(1.5)
        self.assertEqual(self.backend.conn_count, 0)

    def test_11_concurrent_two_sided_stress(self):
        """16 concurrent threads mixing plaintext, STARTTLS, SMTPS, RAM & disk-spilled bodies."""
        ctx = ssl.create_default_context(cafile=self.pki["ca_crt"])
        errors = []

        def worker(i):
            try:
                body = (f"W{i:02d}-" + "M" * 60 + "\r\n") * (60 if i % 2 == 0 else 4)
                msg = f"From: w{i}@example.com\r\nSubject: Stress {i}\r\n\r\n{body}"
                tmo = 90 if ENABLE_VALGRIND else 20
                if i % 3 == 0:
                    with smtplib.SMTP_SSL("127.0.0.1", self.smtps_port, timeout=tmo, context=ctx) as s:
                        s.ehlo(f"w{i}.test")
                        s.sendmail(f"w{i}@example.com", [f"r{i}@example.org"], msg)
                else:
                    with smtplib.SMTP("127.0.0.1", self.listen_port, timeout=tmo) as s:
                        s.ehlo(f"w{i}.test")
                        if i % 3 == 1:
                            s.starttls(context=ctx)
                            s.ehlo(f"w{i}.test")
                        s.sendmail(f"w{i}@example.com", [f"r{i}@example.org"], msg)
            except Exception as e:
                errors.append((i, repr(e)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [], f"Concurrent failures: {errors}")
        self.assertEqual(len(self.backend.messages), 16)
        received_senders = {m["from"] for m in self.backend.messages}
        self.assertEqual(received_senders, {f"w{i}@example.com" for i in range(16)})
        self.assertEqual(os.listdir(self.harness.spool_dir), [])


# =============================================================================
# Suite 2: Backend TLS Modes (STARTTLS, Implicit, Opportunistic, Bad Cert Verify)
# =============================================================================

class TestBackendTLSAndFailover(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_betls_")
        cls.pki = generate_pki(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _run_proxy_case(self, name, conf_extra, be_list):
        listen_port = get_free_port()
        if len(be_list) == 1:
            be_cfg = f'backend_socket = "inet:{be_list[0]}@127.0.0.1"\n'
        else:
            items = ", ".join(f'"inet:{p}@127.0.0.1"' for p in be_list)
            be_cfg = f'backend_socket = ( {items} )\n'
        conf = (
            f'listen_socket = "inet:{listen_port}@127.0.0.1"\n'
            + be_cfg
            + conf_extra
        )
        h = MopherProxyHarness(self.tmp.name, name, conf, "eom accept\n", listen_port=listen_port)
        h.start()
        return h

    def test_backend_starttls_with_proxy_and_xforward(self):
        be = RecordingBackendMTA(
            cert_path=self.pki["srv_crt"], key_path=self.pki["srv_key"],
            allow_starttls=True, expect_proxy=True, allow_xforward=True,
        )
        h = self._run_proxy_case("be_starttls", f"""
backend_tls = "starttls"
backend_tls_ca = "{self.pki['ca_crt']}"
backend_tls_sni = "localhost"
backend_tls_verify = 1
backend_proxy_protocol = 1
backend_xforward = 1
""", [be.port])
        try:
            with smtplib.SMTP("127.0.0.1", h.listen_port, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("a@example.com", ["b@example.org"], "Subject: STLS\r\n\r\nHi\r\n")
            self.assertEqual(len(be.messages), 1)
            m = be.messages[0]
            self.assertTrue(m["tls"])
            self.assertEqual(m["sni"], "localhost")
            self.assertTrue(m["proxy_v1"].startswith("PROXY TCP4 127.0.0.1 127.0.0.1 "))
            self.assertIn("ADDR=127.0.0.1", m["xforward"])
            # Ensure XFORWARD occurred AFTER STARTTLS in backend command trace
            verbs = [v for v, _ in be.connections[0]["commands"]]
            self.assertLess(verbs.index("STARTTLS"), verbs.index("XFORWARD"))
        finally:
            h.stop()
            be.close()

    def test_backend_implicit_tls(self):
        be = RecordingBackendMTA(
            cert_path=self.pki["srv_crt"], key_path=self.pki["srv_key"],
            implicit_tls=True, expect_proxy=False, allow_xforward=False,
        )
        h = self._run_proxy_case("be_implicit", f"""
backend_tls = "implicit"
backend_tls_ca = "{self.pki['ca_crt']}"
backend_tls_sni = "localhost"
backend_tls_verify = 1
""", [be.port])
        try:
            with smtplib.SMTP("127.0.0.1", h.listen_port, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("a@example.com", ["b@example.org"], "Subject: Impl\r\n\r\nHi\r\n")
            self.assertEqual(len(be.messages), 1)
            self.assertTrue(be.messages[0]["tls"])
            self.assertEqual(be.messages[0]["sni"], "localhost")
            self.assertNotIn("STARTTLS", [v for v, _ in be.connections[0]["commands"]])
        finally:
            h.stop()
            be.close()

    def test_backend_opportunistic_tls_fallback_to_plaintext(self):
        be_plain = RecordingBackendMTA(allow_starttls=False, allow_xforward=False)
        h = self._run_proxy_case("be_opp", f"""
backend_tls = "opportunistic"
backend_tls_ca = "{self.pki['ca_crt']}"
backend_tls_verify = 1
""", [be_plain.port])
        try:
            with smtplib.SMTP("127.0.0.1", h.listen_port, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("a@example.com", ["b@example.org"], "Subject: Opp\r\n\r\nHi\r\n")
            self.assertEqual(len(be_plain.messages), 1)
            self.assertFalse(be_plain.messages[0]["tls"])
        finally:
            h.stop()
            be_plain.close()

    def test_backend_tls_verify_rejects_untrusted_cert(self):
        be_bad = RecordingBackendMTA(
            cert_path=self.pki["bad_crt"], key_path=self.pki["bad_key"],
            allow_starttls=True, allow_xforward=False,
        )
        h = self._run_proxy_case("be_badcert", f"""
backend_tls = "starttls"
backend_tls_ca = "{self.pki['ca_crt']}"
backend_tls_sni = "localhost"
backend_tls_verify = 1
""", [be_bad.port])
        try:
            cli = RawSMTPClient(h.listen_port)
            try:
                cli.read_reply()
                cli.cmd("EHLO c.test")
                self.assertEqual(cli.cmd("MAIL FROM:<a@example.com>")[0], 250)
                c, l = cli.cmd("RCPT TO:<b@example.org>")
                self.assertEqual(c, 451, f"Expected 451 on untrusted backend cert, got {c} {l}")
                self.assertIn("4.7.5", l[0])
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertEqual(len(be_bad.messages), 0)
        finally:
            h.stop()
            be_bad.close()

    def test_backend_failover_and_per_ip_connection_limit(self):
        """Dead first backend fails over to live second backend; 4th concurrent IP conn gets 421."""
        dead_port = get_free_port()  # nothing listening here
        be_live = RecordingBackendMTA()
        h = self._run_proxy_case("be_failover", """
connect_timeout = 2
connect_retries = 1
max_connections_per_ip = 3
""", [dead_port, be_live.port])
        try:
            # 1. Round-robin failover from dead_port to be_live
            with smtplib.SMTP("127.0.0.1", h.listen_port, timeout=10) as s:
                s.ehlo("fo.test")
                s.sendmail("a@example.com", ["b@example.org"], "Subject: FO\r\n\r\nOk\r\n")
            self.assertEqual(len(be_live.messages), 1)

            # 2. Per-IP concurrency limit (3 allowed, 4th gets immediate 421)
            held = []
            try:
                for _ in range(3):
                    c = RawSMTPClient(h.listen_port)
                    self.assertEqual(c.read_reply()[0], 220)
                    held.append(c)

                c4 = RawSMTPClient(h.listen_port)
                try:
                    code, lines = c4.read_reply()
                    self.assertEqual(code, 421, f"Expected 421 on 4th conn, got {code} {lines}")
                finally:
                    c4.close()
            finally:
                for c in held:
                    c.close()

            # After closing held sockets, a new connection succeeds
            time.sleep(0.2)
            c5 = RawSMTPClient(h.listen_port)
            try:
                self.assertEqual(c5.read_reply()[0], 220)
                c5.cmd("QUIT")
            finally:
                c5.close()
        finally:
            h.stop()
            be_live.close()


# =============================================================================
# Suite 3: SMTP MTA Interoperability Cases (2011-2026 Audit Coverage)
# =============================================================================

def _dkim_sign_simple_simple(tmpdir, privkey_path, headers_list, body_bytes,
                             domain="dkim.example.test", selector="sel1"):
    """
    Create a genuine RFC 6376 DKIM-Signature (rsa-sha256, c=simple/simple)
    signing the given headers and raw body bytes via openssl.
    """
    # RFC 6376 simple body canonicalization: strip trailing empty CRLF lines, ensure 1 CRLF
    canon_body = body_bytes
    while canon_body.endswith(b"\r\n\r\n"):
        canon_body = canon_body[:-2]
    if not canon_body.endswith(b"\r\n"):
        canon_body += b"\r\n"
    bh = base64.b64encode(hashlib.sha256(canon_body).digest()).decode("ascii")

    h_names = ":".join(k.lower() for k, _ in headers_list)
    dkim_stub = (
        f"DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; "
        f"d={domain}; s={selector}; h={h_names}; bh={bh}; b="
    )

    signed_data = b"".join(
        f"{k}: {v}\r\n".encode("utf-8") for k, v in headers_list
    ) + dkim_stub.encode("ascii")

    data_path = os.path.join(tmpdir, "dkim_sign_input.bin")
    sig_path = os.path.join(tmpdir, "dkim_sig.bin")
    with open(data_path, "wb") as f:
        f.write(signed_data)
    run_cmd(["openssl", "dgst", "-sha256", "-sign", privkey_path, "-out", sig_path, data_path])
    with open(sig_path, "rb") as f:
        sig_b64 = base64.b64encode(f.read()).decode("ascii")

    return dkim_stub + sig_b64


def _dkim_verify_simple_simple(tmpdir, pubkey_path, raw_msg):
    """
    Verify an RFC 6376 DKIM-Signature (c=simple/simple) against raw message bytes
    as received on the backend MTA, even after proxy prepended Received/X-Mopher headers.
    """
    hdr_block, sep, body = raw_msg.partition(b"\r\n\r\n")
    assert sep == b"\r\n\r\n", "Missing header/body separator"

    # Parse raw headers preserving exact bytes (unfolding continuation lines)
    raw_lines = hdr_block.split(b"\r\n")
    headers = []
    for ln in raw_lines:
        if ln.startswith((b" ", b"\t")) and headers:
            headers[-1] = (headers[-1][0], headers[-1][1] + b"\r\n" + ln)
        else:
            name, _, _ = ln.partition(b":")
            headers.append((name.decode("ascii", errors="replace"), ln))

    dkim_raw = None
    for name, raw_ln in headers:
        if name.lower() == "dkim-signature":
            dkim_raw = raw_ln
            break
    assert dkim_raw is not None, "DKIM-Signature header missing on backend"

    dkim_str = dkim_raw.decode("ascii")
    m_h = re.search(r"\bh=([^;]+)", dkim_str)
    m_bh = re.search(r"\bbh=([^;]+)", dkim_str)
    m_b = re.search(r"\bb=([A-Za-z0-9+/=\s]+)$", dkim_str)
    assert m_h and m_bh and m_b, f"Malformed DKIM-Signature: {dkim_str}"

    # 1. Verify body hash (bh=)
    canon_body = body
    while canon_body.endswith(b"\r\n\r\n"):
        canon_body = canon_body[:-2]
    if not canon_body.endswith(b"\r\n"):
        canon_body += b"\r\n"
    actual_bh = base64.b64encode(hashlib.sha256(canon_body).digest()).decode("ascii")
    assert actual_bh == m_bh.group(1).strip(), (
        f"DKIM body hash mismatch! expected={m_bh.group(1).strip()} actual={actual_bh}"
    )

    # 2. Reconstruct signed header bytes in h= order (bottom-up per RFC 6376) + stripped DKIM header
    remaining = list(headers)
    signed_parts = []
    for want in [x.strip().lower() for x in m_h.group(1).split(":")]:
        for idx in range(len(remaining) - 1, -1, -1):
            if remaining[idx][0].lower() == want:
                signed_parts.append(remaining.pop(idx)[1] + b"\r\n")
                break
    dkim_no_b = re.sub(r"(\bb=)[A-Za-z0-9+/=\s]+$", r"\1", dkim_str).encode("ascii")
    verify_input = b"".join(signed_parts) + dkim_no_b

    sig_bytes = base64.b64decode(re.sub(r"\s+", "", m_b.group(1)))
    in_path = os.path.join(tmpdir, "dkim_verify_input.bin")
    sig_path = os.path.join(tmpdir, "dkim_verify_sig.bin")
    with open(in_path, "wb") as f:
        f.write(verify_input)
    with open(sig_path, "wb") as f:
        f.write(sig_bytes)

    res = run_cmd(
        ["openssl", "dgst", "-sha256", "-verify", pubkey_path, "-signature", sig_path, in_path],
        check=False,
    )
    assert res.returncode == 0, f"DKIM RSA verification failed: {res.stdout} {res.stderr}"


class TestSMTPInteropCases(unittest.TestCase):
    """
    Tests covering relevant documented SMTP MTA interoperability cases
    (framing, smuggling, DKIM preservation, BDAT/DATA, pipelining, envelope
    parsing, SMTPUTF8, reply codes, exact size accounting, TLS negotiation, IPv6).
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_interop_")
        cls.pki = generate_pki(cls.tmp.name)
        cls.backend = RecordingBackendMTA(allow_xforward=True)
        cls.listen_port = get_free_port()

        # Generate a dedicated DKIM RSA-2048 keypair for end-to-end DKIM verification
        cls.dkim_priv = os.path.join(cls.tmp.name, "dkim.key")
        cls.dkim_pub = os.path.join(cls.tmp.name, "dkim.pub")
        run_cmd(["openssl", "genrsa", "-out", cls.dkim_priv, "2048"])
        run_cmd(["openssl", "rsa", "-in", cls.dkim_priv, "-pubout", "-out", cls.dkim_pub])

        conf = f"""
listen_socket = "inet:{cls.listen_port}@127.0.0.1"
backend_socket = "inet:{cls.backend.port}@127.0.0.1"
backend_xforward = 1
tls_cert = "{cls.pki['srv_crt']}"
tls_key = "{cls.pki['srv_key']}"
strict_crlf = 1
message_memory_limit = 2048
message_max_size = 4096
"""
        acl = """
envrcpt envrcpt_addr == "acl-reject@example.org" reject reply "550" xcode "5.7.1" message "ACL rejected rcpt"
envrcpt continue
eom envrcpt_addr == "acl-eom-reject@example.org" reject reply "550" xcode "5.7.1" message "ACL rejected EOM"
eom add header "X-Interop-Proto" value protocol
eom !(helo is null) add header "X-Interop-Helo" value helo
eom accept
"""
        cls.harness = MopherProxyHarness(
            cls.tmp.name, "interop", conf, acl, listen_port=cls.listen_port
        )
        cls.harness.start()

    @classmethod
    def tearDownClass(cls):
        cls.harness.stop()
        cls.backend.close()
        cls.tmp.cleanup()

    def setUp(self):
        self.backend.reset_records()
        self.backend.reject_rcpts.clear()
        self.backend.reject_mail_from.clear()
        self.backend.reject_data_cmd = None
        self.backend.reject_eom_fn = None
        self.backend.drop_next_after_rcpt = 0
        self.backend.drop_next_mid_data = False
        self.backend.reject_ehlo = False
        self.backend.reject_starttls_reply = None
        self.backend.multiline_replies = False
        self.backend.advertise_smtputf8 = True

    def test_01_bare_lf_bare_cr_and_smtp_smuggling_variants(self):
        """Cases #1, #2, #3: Bare LF, bare CR, and all SMTP smuggling EOD sequences rejected."""
        payloads = [
            ("bare_lf", b"Subject: X\r\n\r\nLine1\nLine2\r\n.\r\n"),
            ("bare_cr", b"Subject: X\r\n\r\nLine1\rLine2\r\n.\r\n"),
            ("bare_cr_before_crlf", b"Subject: X\r\n\r\nLine1\r\r\n.\r\n"),
            ("smuggle_lf_dot_lf",
             b"Subject: Outer\r\n\r\nHi\n.\nMAIL FROM:<evil@bad>\r\nRCPT TO:<victim@example.org>\r\nDATA\r\nSubject: Smuggled\r\n\r\nPwn\r\n.\r\n"),
            ("smuggle_cr_dot_cr", b"Subject: Outer\r\n\r\nHi\r.\rMAIL FROM:<evil@bad>\r\n.\r\n"),
            ("smuggle_lf_dot_crlf", b"Subject: Outer\r\n\r\nHi\n.\r\nMAIL FROM:<evil@bad>\r\n.\r\n"),
            ("smuggle_cr_dot_lf", b"Subject: Outer\r\n\r\nHi\r.\nMAIL FROM:<evil@bad>\r\n.\r\n"),
            ("smuggle_crlf_dot_lf", b"Subject: Outer\r\n\r\nHi\r\n.\nMAIL FROM:<evil@bad>\r\n.\r\n"),
        ]
        for label, payload in payloads:
            self.backend.reset_records()
            cli = RawSMTPClient(self.listen_port)
            try:
                cli.read_reply()
                cli.cmd("EHLO smuggle.test")
                self.assertEqual(cli.cmd("MAIL FROM:<a@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw(payload)
                c, l = cli.read_reply()
                self.assertEqual(c, 550, f"Case {label}: expected 550, got {c} {l}")
                self.assertIn("5.6.2", l[0], f"Case {label}: expected 5.6.2 in {l}")
            finally:
                cli.close()
            self.assertEqual(len(self.backend.messages), 0, f"Case {label}: backend got message!")
            self.assertEqual(self.backend.connections[0]["data_count"], 0, f"Case {label}: backend got DATA!")

    def test_02_dkim_preservation_long_lines_8bit_and_dot_stuffing(self):
        """Cases #2, #4, #5, #6: DKIM signature survives >998-byte lines, 8-bit UTF-8, and leading dots."""
        long_line = ("L" * 1500).encode("ascii")  # > 998 octets (RFC 5321), < 8192 SMTP_MAX_LINE
        utf8_line = "Grüß Gott — naïve café 日本語 8bit".encode("utf-8")
        body = (
            b".leading-single-dot\r\n"
            b"..leading-double-dot\r\n"
            b"...leading-triple-dot\r\n"
            + long_line + b"\r\n"
            + utf8_line + b"\r\n"
        )
        hdrs = [
            ("From", "dkim@dkim.example.test"),
            ("To", "b@example.org"),
            ("Subject", "DKIM Interop Preservation"),
            ("MIME-Version", "1.0"),
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Content-Transfer-Encoding", "8bit"),
        ]
        dkim_hdr = _dkim_sign_simple_simple(self.tmp.name, self.dkim_priv, hdrs, body)
        raw_msg = (
            dkim_hdr.encode("ascii") + b"\r\n"
            + b"".join(f"{k}: {v}\r\n".encode("utf-8") for k, v in hdrs)
            + b"\r\n"
            + body
        )

        # Dot-stuff for wire transmission
        wire_lines = []
        for ln in raw_msg.split(b"\r\n")[:-1]:
            if ln.startswith(b"."):
                wire_lines.append(b"." + ln)
            else:
                wire_lines.append(ln)
        wire_payload = b"\r\n".join(wire_lines) + b"\r\n.\r\n"

        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO dkim.test")
            self.assertEqual(cli.cmd("MAIL FROM:<dkim@dkim.example.test> BODY=8BITMIME")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw(wire_payload)
            c, l = cli.read_reply()
            self.assertEqual(c, 250, f"DKIM relay failed: {c} {l}")
            cli.cmd("QUIT")
        finally:
            cli.close()

        self.assertEqual(len(self.backend.messages), 1)
        delivered = self.backend.messages[0]
        # Exact body preserved (no wrapping of 1500-byte line, no QP conversion, exact dot round-trip)
        self.assertEqual(delivered["body_raw"], body)
        # Cryptographic DKIM verification on backend side MUST succeed!
        _dkim_verify_simple_simple(self.tmp.name, self.dkim_pub, delivered["raw"])

        # Also verify a line > SMTP_MAX_LINE (8192 bytes) is rejected cleanly with 500 5.2.3
        self.backend.reset_records()
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO toolong.test")
            self.assertEqual(cli.cmd("MAIL FROM:<a@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw(b"Subject: HugeLine\r\n\r\n" + (b"A" * 9000) + b"\r\n.\r\n")
            c, l = cli.read_reply()
            self.assertEqual(c, 500, f"Expected 500 on >8192 line, got {c} {l}")
            self.assertIn("5.2.3", l[0])
        finally:
            cli.close()
        self.assertEqual(len(self.backend.messages), 0)

    def test_03_bdat_not_advertised_and_reused_conn_after_reject(self):
        """Cases #7, #8, #9, #39, #46: BDAT/BINARYMIME/REQUIRETLS/DSN omitted; clean state on reuse."""
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            c, ehlo_lines = cli.cmd("EHLO caps.test")
            self.assertEqual(c, 250)
            ehlo_text = "\n".join(ehlo_lines).upper()
            for unsupported in ("CHUNKING", "BINARYMIME", "REQUIRETLS", "DSN"):
                self.assertNotIn(unsupported, ehlo_text, f"{unsupported} must not be advertised")

            # BDAT rejected with 502
            self.assertEqual(cli.cmd("BDAT 5 LAST")[0], 502)

            # All recipients rejected -> DATA returns 503, BDAT returns 502, state stays sane
            self.assertEqual(cli.cmd("MAIL FROM:<first@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<acl-reject@example.org>")[0], 550)
            self.assertEqual(cli.cmd("DATA")[0], 503)
            self.assertEqual(cli.cmd("BDAT 5 LAST")[0], 502)
            self.assertEqual(cli.cmd("RSET")[0], 250)

            # EOM-rejected message on same connection
            self.assertEqual(cli.cmd("MAIL FROM:<rejected-tx@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<acl-eom-reject@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("X-Stale-Hdr: leaked\r\nSubject: Rejected\r\n\r\nBad\r\n.\r\n")
            self.assertEqual(cli.read_reply()[0], 550)

            # Next message on the SAME reused connection must have completely fresh state
            self.assertEqual(cli.cmd("MAIL FROM:<clean@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<good@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: Fresh\r\n\r\nClean\r\n.\r\n")
            self.assertEqual(cli.read_reply()[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()

        self.assertEqual(len(self.backend.messages), 1)
        m = self.backend.messages[0]
        self.assertEqual(m["from"], "clean@example.com")
        self.assertEqual(m["rcpts"], ["good@example.org"])
        self.assertNotIn(b"X-Stale-Hdr", m["headers_raw"])

    def test_04_helo_variants_pipelining_and_disconnect_after_reject(self):
        """Cases #10, #11, #12, #14, #15, #18: Early EHLO, missing HELO, underscores/literals, pipelining."""
        # Case #10: Client sends EHLO before reading 220 banner -> replies still ordered cleanly
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.send_raw("EHLO premature.test\r\n")
            self.assertEqual(cli.read_reply()[0], 220)
            self.assertEqual(cli.read_reply()[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()

        # Case #11: MAIL FROM without prior HELO/EHLO -> rejected 503 by secure default (smtp_require_helo=1)
        cli = RawSMTPClient(self.listen_port)
        try:
            self.assertEqual(cli.read_reply()[0], 220)
            c, l = cli.cmd("MAIL FROM:<nohelo@example.com>")
            self.assertEqual(c, 503, f"Expected 503 when smtp_require_helo=1, got {c} {l}")
            cli.cmd("QUIT")
        finally:
            cli.close()

        # Case #11 (permissive mode): smtp_require_helo = 0 accepts MAIL FROM without HELO (protocol=SMTP)
        be_perm = RecordingBackendMTA(allow_xforward=False)
        p_perm = get_free_port()
        h_perm = MopherProxyHarness(
            self.tmp.name, "nohelo_perm",
            f'listen_socket = "inet:{p_perm}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_perm.port}@127.0.0.1"\n'
            f'smtp_require_helo = 0\n',
            'eom add header "X-Interop-Proto" value protocol\neom accept\n',
            listen_port=p_perm,
        )
        h_perm.start()
        try:
            cli = RawSMTPClient(p_perm)
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                self.assertEqual(cli.cmd("MAIL FROM:<nohelo@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("Subject: NoHelo\r\n\r\nOk\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250)
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertIn(b"X-Interop-Proto: SMTP\r\n", be_perm.messages[-1]["headers_raw"])
        finally:
            h_perm.stop()
            be_perm.close()

        # Case #12: HELO/EHLO hostnames with underscore, unqualified name, IPv4 & IPv6 literals
        for helo_cmd in (
            "EHLO host_with_underscore.test",
            "HELO unqualifiedhost",
            "EHLO [127.0.0.1]",
            "EHLO [IPv6:::1]",
        ):
            cli = RawSMTPClient(self.listen_port)
            try:
                cli.read_reply()
                c, _ = cli.cmd(helo_cmd)
                self.assertEqual(c, 250, f"{helo_cmd} failed with {c}")
                cli.cmd("QUIT")
            finally:
                cli.close()

        # Case #14: Premature command pipelined with STARTTLS (CVE-2011-0411) -> 501 + disconnect
        self.backend.reset_records()
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO pipe-tls.test")
            cli.send_raw("STARTTLS\r\nMAIL FROM:<injected@evil.test>\r\n")
            c, l = cli.read_reply()
            self.assertEqual(c, 501, f"Expected 501 on STARTTLS pipeline, got {c} {l}")
        finally:
            cli.close()
        self.assertEqual(self.backend.conn_count, 0)

        # Case #15: Valid PIPELINING batch with mixed failing + succeeding RCPT -> 1:1 reply match
        self.backend.reset_records()
        self.backend.reject_rcpts["bad-pipe@example.org"] = (550, "5.1.1 No such user")
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO pipe.test")
            cli.send_raw(
                "MAIL FROM:<pipe@example.com>\r\n"
                "RCPT TO:<bad-pipe@example.org>\r\n"
                "RCPT TO:<good-pipe@example.org>\r\n"
                "DATA\r\n"
            )
            self.assertEqual(cli.read_reply()[0], 250)  # MAIL
            self.assertEqual(cli.read_reply()[0], 550)  # bad RCPT
            self.assertEqual(cli.read_reply()[0], 250)  # good RCPT
            self.assertEqual(cli.read_reply()[0], 354)  # DATA
            cli.send_raw("Subject: Pipelined\r\n\r\nBody\r\n.\r\n")
            self.assertEqual(cli.read_reply()[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(len(self.backend.messages), 1)
        self.assertEqual(self.backend.messages[0]["rcpts"], ["good-pipe@example.org"])

        # Case #18: Disconnect immediately after pipelined permanent rejection -> clean recovery
        self.backend.reset_records()
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO disc.test")
            cli.send_raw(
                "MAIL FROM:<disc@example.com>\r\n"
                "RCPT TO:<bad-pipe@example.org>\r\n"
                "RCPT TO:<other@example.org>\r\n"
            )
            self.assertEqual(cli.read_reply()[0], 250)
            self.assertEqual(cli.read_reply()[0], 550)
        finally:
            cli.close()
        time.sleep(0.1)
        self.assertEqual(len(self.backend.messages), 0)

    def test_05_envelope_address_interoperability(self):
        """Cases #19-#25: Bare addr, display-name reject, quoted local, trailing dot, case, plus, null sender."""
        # Case #20: Display names in envelope MUST be rejected 501
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO env.test")
            self.assertEqual(cli.cmd("MAIL FROM: Alice <alice@example.com>")[0], 501)
            self.assertEqual(cli.cmd('MAIL FROM: "Alice" <alice@example.com>')[0], 501)
            self.assertEqual(cli.cmd("MAIL FROM:<ok@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO: Bob <bob@example.org>")[0], 501)
            self.assertEqual(cli.cmd('RCPT TO: "Bob" <bob@example.org>')[0], 501)
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(self.backend.conn_count, 0)

        # Cases #19, #21, #22, #23, #24, #25: Valid/tolerated envelope forms preserved to backend
        env_cases = [
            # (label, raw MAIL cmd, raw RCPT cmd, expected backend from, expected backend rcpt)
            ("bare_no_brackets", "MAIL FROM: bare@example.com", "RCPT TO: barercpt@example.org",
             "bare@example.com", "barercpt@example.org"),
            ("quoted_local_part", 'MAIL FROM:<"first last"@example.org>', 'RCPT TO:<"a\\"b"@example.org>',
             '"first last"@example.org', '"a\\"b"@example.org'),
            ("trailing_dot_domain", "MAIL FROM:<u@example.com.>", "RCPT TO:<r@example.org.>",
             "u@example.com.", "r@example.org."),
            ("case_sensitive_local", "MAIL FROM:<Smith@Example.COM>", "RCPT TO:<CaseUser@Example.ORG>",
             "Smith@Example.COM", "CaseUser@Example.ORG"),
            ("plus_and_dots", "MAIL FROM:<first.last+tag@example.com>", "RCPT TO:<bob.s+news@example.org>",
             "first.last+tag@example.com", "bob.s+news@example.org"),
            ("null_bounce_sender", "MAIL FROM:<>", "RCPT TO:<bounce-target@example.org>",
             "", "bounce-target@example.org"),
        ]
        for label, mail_cmd, rcpt_cmd, exp_from, exp_rcpt in env_cases:
            self.backend.reset_records()
            cli = RawSMTPClient(self.listen_port)
            try:
                cli.read_reply()
                cli.cmd("EHLO env-cases.test")
                self.assertEqual(cli.cmd(mail_cmd)[0], 250, f"{label} MAIL failed")
                self.assertEqual(cli.cmd(rcpt_cmd)[0], 250, f"{label} RCPT failed")
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw(f"Subject: {label}\r\n\r\nOk\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250, f"{label} EOM failed")
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertEqual(len(self.backend.messages), 1, label)
            self.assertEqual(self.backend.messages[0]["from"], exp_from, label)
            self.assertEqual(self.backend.messages[0]["rcpts"], [exp_rcpt], label)

    def test_06_smtputf8_utf8_headers_and_backend_unsupported(self):
        """Cases #6, #26, #27: UTF-8 envelope/headers/body relayed verbatim; 5.6.7 relayed if backend lacks SMTPUTF8."""
        # A. Backend supports SMTPUTF8 -> UTF-8 envelope, raw UTF-8 Subject (incl. 'ß'), 8-bit body
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO utf8.test")
            self.assertEqual(cli.cmd("MAIL FROM:<müller@straße.example> SMTPUTF8")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<josé@bücher.example>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw(
                "From: müller@straße.example\r\n"
                "Subject: Grüße aus München — Straße\r\n\r\n"
                "UTF-8 body: äöüß € 日本語\r\n.\r\n"
            )
            self.assertEqual(cli.read_reply()[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()

        self.assertEqual(len(self.backend.messages), 1)
        m = self.backend.messages[0]
        self.assertEqual(m["from"], "müller@straße.example")
        self.assertEqual(m["rcpts"], ["josé@bücher.example"])
        self.assertIn("Grüße aus München — Straße".encode("utf-8"), m["headers_raw"])
        self.assertIn("äöüß € 日本語".encode("utf-8"), m["body_raw"])

        # B. Backend lacks SMTPUTF8 and rejects with 550 5.6.7 -> relayed cleanly at first RCPT TO
        self.backend.reset_records()
        self.backend.advertise_smtputf8 = False
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO utf8-nosup.test")
            self.assertEqual(cli.cmd("MAIL FROM:<müller@example.com> SMTPUTF8")[0], 250)
            c, l = cli.cmd("RCPT TO:<josé@example.org>")
            self.assertEqual(c, 550)
            self.assertIn("5.6.7", l[0])
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(len(self.backend.messages), 0)

    def test_07_status_codes_multiline_conflicting_and_partial_rcpt(self):
        """Cases #16, #28, #29, #30, #31, #32: Multiline replies, 4xx/5xx class, conflicting xcodes, 452/552, DATA reject."""
        # A. Multiline replies from backend + conflicting 3-digit vs enhanced status codes + 452/552
        self.backend.multiline_replies = True
        self.backend.reject_rcpts["conflict-temp@example.org"] = (451, "5.7.1 Temp wins over 5.7.1")
        self.backend.reject_rcpts["conflict-perm@example.org"] = (550, "4.7.1 Perm wins over 4.7.1")
        self.backend.reject_rcpts["excess-452@example.org"] = (452, "4.5.3 Too many recipients")
        self.backend.reject_rcpts["excess-552@example.org"] = (552, "5.5.3 Recipient storage full")

        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO codes.test")
            self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)

            # 3-digit code class ALWAYS preserved (Cases #29, #30, #31)
            c, l = cli.cmd("RCPT TO:<conflict-temp@example.org>")
            self.assertEqual(c, 451, f"4xx must stay 451 despite 5.7.1: {c} {l}")
            c, l = cli.cmd("RCPT TO:<conflict-perm@example.org>")
            self.assertEqual(c, 550, f"5xx must stay 550 despite 4.7.1: {c} {l}")
            c, l = cli.cmd("RCPT TO:<excess-452@example.org>")
            self.assertEqual(c, 452)
            c, l = cli.cmd("RCPT TO:<excess-552@example.org>")
            self.assertEqual(c, 552)

            # Valid recipient still accepted after partial rejections
            self.assertEqual(cli.cmd("RCPT TO:<ok@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: Multiline\r\n\r\nOk\r\n.\r\n")
            c, l = cli.read_reply()
            self.assertEqual(c, 250)
            self.assertIn("E2EQ00001", l[0])
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(len(self.backend.messages), 1)
        self.assertEqual(self.backend.messages[0]["rcpts"], ["ok@example.org"])

        # B. Cases #28 & #32: Backend accepts RCPT TO then rejects entire transaction at DATA (e.g. Exim recipients_max_reject)
        self.backend.reset_records()
        self.backend.multiline_replies = False
        self.backend.reject_rcpts.clear()
        self.backend.reject_rcpts["bad@example.org"] = (550, "5.1.1 Unknown")
        self.backend.reject_data_cmd = (554, "5.5.0 Transaction rejected at DATA after partial RCPT reject")
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO data-rej.test")
            self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<good@example.org>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<bad@example.org>")[0], 550)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("Subject: DataRej\r\n\r\nBody\r\n.\r\n")
            c, l = cli.read_reply()
            self.assertEqual(c, 554)
            self.assertIn("Transaction rejected at DATA", l[0])
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(len(self.backend.messages), 0)

    def test_08_exact_message_size_boundary_accounting(self):
        """Case #34: Exact message_max_size (4096) boundary tests (below, at, and +1 byte over)."""
        # A. ESMTP SIZE=4096 accepted vs SIZE=4097 rejected immediately (0 backend conns)
        cli = RawSMTPClient(self.listen_port)
        try:
            cli.read_reply()
            cli.cmd("EHLO size-param.test")
            self.assertEqual(cli.cmd("MAIL FROM:<s@example.com> SIZE=4097")[0], 552)
            self.assertEqual(cli.cmd("MAIL FROM:<s@example.com> SIZE=4096")[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(self.backend.conn_count, 0)

        # B. Exact DATA byte count: headers + "\r\n" + body == 4095, 4096, 4097
        # (Note: mopher also adds Received: + X-Interop-* headers after EOM!)
        hdr = b"Subject: SizeBoundary\r\n"  # 23 bytes; +2 for blank separator = 25 bytes
        for total_target, expect_code in ((4095, 250), (4096, 250), (4097, 552)):
            self.backend.reset_records()
            body_len = total_target - len(hdr) - 2
            # Build body of exact byte length ending in \r\n (lines of <= 100 bytes)
            chunks = []
            rem = body_len
            while rem > 100:
                chunks.append(b"B" * 98 + b"\r\n")
                rem -= 100
            assert rem >= 2
            chunks.append(b"B" * (rem - 2) + b"\r\n")
            body = b"".join(chunks)
            self.assertEqual(len(hdr) + 2 + len(body), total_target)

            cli = RawSMTPClient(self.listen_port)
            try:
                cli.read_reply()
                cli.cmd("EHLO boundary.test")
                self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<r@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw(hdr + b"\r\n" + body + b".\r\n")
                c, l = cli.read_reply()
                self.assertEqual(c, expect_code, f"size={total_target}: got {c} {l}")
                cli.cmd("QUIT")
            finally:
                cli.close()

            if expect_code == 250:
                self.assertEqual(len(self.backend.messages), 1, f"size={total_target}")
                self.assertEqual(self.backend.messages[0]["body_raw"], body)
            else:
                self.assertEqual(len(self.backend.messages), 0, f"size={total_target}")
                self.assertEqual(self.backend.connections[0]["data_count"], 0)

    def test_09_backend_helo_fallback_and_opportunistic_vs_required_starttls(self):
        """Cases #13, #40: Backend EHLO->HELO fallback; opportunistic STARTTLS retry vs required deferral."""
        # A. Case #13: Backend rejects EHLO with 500 -> mopher falls back to HELO and delivers
        be_helo = RecordingBackendMTA(allow_xforward=False)
        be_helo.reject_ehlo = True
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "helo_fb",
            f'listen_socket = "inet:{p}@127.0.0.1"\nbackend_socket = "inet:{be_helo.port}@127.0.0.1"\n',
            "eom accept\n", listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            with smtplib.SMTP("127.0.0.1", p, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("a@example.com", ["b@example.org"], "Subject: HeloFB\r\n\r\nHi\r\n")
            self.assertEqual(len(be_helo.messages), 1)
            verbs = [v for v, _ in be_helo.connections[0]["commands"]]
            self.assertIn("EHLO", verbs)
            self.assertIn("HELO", verbs)
            self.assertLess(verbs.index("EHLO"), verbs.index("HELO"))
        finally:
            h.stop()
            be_helo.close()

        # B. Case #40 (opportunistic): Backend advertises STARTTLS then rejects with 454 -> plaintext fallback
        be_broken_tls = RecordingBackendMTA(
            cert_path=self.pki["srv_crt"], key_path=self.pki["srv_key"],
            allow_starttls=True, allow_xforward=False,
        )
        be_broken_tls.reject_starttls_reply = (454, "4.7.0 TLS temporarily unavailable")
        p2 = get_free_port()
        h2 = MopherProxyHarness(
            self.tmp.name, "opp_454",
            f'listen_socket = "inet:{p2}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_broken_tls.port}@127.0.0.1"\n'
            f'backend_tls = "opportunistic"\n'
            f'backend_tls_ca = "{self.pki["ca_crt"]}"\n'
            f'backend_tls_verify = 1\n',
            "eom accept\n", listen_port=p2,
        )
        h2.start()
        try:
            with smtplib.SMTP("127.0.0.1", p2, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("a@example.com", ["b@example.org"], "Subject: Opp454\r\n\r\nFallback\r\n")
            self.assertEqual(len(be_broken_tls.messages), 1)
            self.assertFalse(be_broken_tls.messages[0]["tls"])
            self.assertEqual(be_broken_tls.conn_count, 2, "Expected reconnect to plaintext after 454")
        finally:
            h2.stop()
            be_broken_tls.close()

        # C. Case #40 (opportunistic bad cert handshake failure): reconnects and delivers plaintext
        be_bad_cert = RecordingBackendMTA(
            cert_path=self.pki["bad_crt"], key_path=self.pki["bad_key"],
            allow_starttls=True, allow_xforward=False,
        )
        p3 = get_free_port()
        h3 = MopherProxyHarness(
            self.tmp.name, "opp_badcert",
            f'listen_socket = "inet:{p3}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_bad_cert.port}@127.0.0.1"\n'
            f'backend_tls = "opportunistic"\n'
            f'backend_tls_ca = "{self.pki["ca_crt"]}"\n'
            f'backend_tls_sni = "localhost"\n'
            f'backend_tls_verify = 1\n',
            "eom accept\n", listen_port=p3,
        )
        h3.start()
        try:
            with smtplib.SMTP("127.0.0.1", p3, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("a@example.com", ["b@example.org"], "Subject: OppBadCert\r\n\r\nFallback\r\n")
            self.assertEqual(len(be_bad_cert.messages), 1)
            self.assertFalse(be_bad_cert.messages[0]["tls"])
            self.assertEqual(be_bad_cert.conn_count, 2)
        finally:
            h3.stop()
            be_bad_cert.close()

    def test_10_tls_version_mismatch_cipher_mismatch_and_clean_shutdown(self):
        """Cases #42, #43, #45: TLS min_version rejection, cipher mismatch, clean TLS close on QUIT."""
        # A. Server requires TLSv1.3 -> TLSv1.2-only client rejected; TLSv1.3 succeeds & closes cleanly
        be = RecordingBackendMTA(allow_xforward=False)
        p13 = get_free_port()
        h13 = MopherProxyHarness(
            self.tmp.name, "tls13_only",
            f'listen_socket = "inet:{p13}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'tls_cert = "{self.pki["srv_crt"]}"\n'
            f'tls_key = "{self.pki["srv_key"]}"\n'
            f'tls_min_version = "TLSv1.3"\n',
            "eom accept\n", listen_port=p13,
        )
        h13.start()
        try:
            # TLS 1.2 client fails handshake (Case #42)
            ctx12 = ssl.create_default_context(cafile=self.pki["ca_crt"])
            ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
            cli = RawSMTPClient(p13)
            try:
                cli.read_reply()
                cli.cmd("EHLO old-tls.test")
                self.assertEqual(cli.cmd("STARTTLS")[0], 220)
                with self.assertRaises((ssl.SSLError, OSError)):
                    ctx12.wrap_socket(cli.sock, server_hostname="localhost")
            finally:
                cli.close()

            # TLS 1.3 client succeeds and connection closes cleanly after QUIT (Case #45)
            ctx13 = ssl.create_default_context(cafile=self.pki["ca_crt"])
            ctx13.minimum_version = ssl.TLSVersion.TLSv1_3
            cli = RawSMTPClient(p13)
            try:
                cli.read_reply()
                cli.cmd("EHLO tls13.test")
                cli.starttls(ctx13)
                self.assertEqual(cli.sock.version(), "TLSv1.3")
                self.assertEqual(cli.cmd("EHLO tls13.test")[0], 250)
                self.assertEqual(cli.cmd("MAIL FROM:<a@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("Subject: TLS13\r\n\r\nHi\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250)
                self.assertEqual(cli.cmd("QUIT")[0], 221)
                # Server must close TCP/TLS session after QUIT (EOF, not open plaintext)
                self.assertEqual(cli.sock.recv(1024), b"")
            finally:
                cli.close()
            self.assertEqual(len(be.messages), 1)
        finally:
            h13.stop()
            be.close()

        # B. Incompatible TLS 1.2 cipher list fails handshake cleanly (Case #43)
        be2 = RecordingBackendMTA(allow_xforward=False)
        pc = get_free_port()
        hc = MopherProxyHarness(
            self.tmp.name, "tls_cipher",
            f'listen_socket = "inet:{pc}@127.0.0.1"\n'
            f'backend_socket = "inet:{be2.port}@127.0.0.1"\n'
            f'tls_cert = "{self.pki["srv_crt"]}"\n'
            f'tls_key = "{self.pki["srv_key"]}"\n'
            f'tls_min_version = "TLSv1.2"\n'
            f'tls_ciphers = "ECDHE-RSA-AES256-GCM-SHA384"\n',
            "eom accept\n", listen_port=pc,
        )
        hc.start()
        try:
            ctx_mismatch = ssl.create_default_context(cafile=self.pki["ca_crt"])
            ctx_mismatch.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx_mismatch.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
            cli = RawSMTPClient(pc)
            try:
                cli.read_reply()
                cli.cmd("EHLO cipher.test")
                self.assertEqual(cli.cmd("STARTTLS")[0], 220)
                with self.assertRaises((ssl.SSLError, OSError)):
                    ctx_mismatch.wrap_socket(cli.sock, server_hostname="localhost")
            finally:
                cli.close()

            # Server remains healthy for a compatible client
            ctx_ok = ssl.create_default_context(cafile=self.pki["ca_crt"])
            with smtplib.SMTP("127.0.0.1", pc, timeout=10) as s:
                s.ehlo("ok.test")
                s.starttls(context=ctx_ok)
                s.ehlo("ok.test")
                s.sendmail("a@example.com", ["b@example.org"], "Subject: CipherOk\r\n\r\nOk\r\n")
            self.assertEqual(len(be2.messages), 1)
        finally:
            hc.stop()
            be2.close()

    def test_11_ipv6_loopback_end_to_end(self):
        """Case #49: Full IPv6 loopback client -> proxy -> backend with PROXY TCP6 & XFORWARD IPV6."""
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
                probe.bind(("::1", 0))
                p6 = probe.getsockname()[1]
        except OSError:
            self.skipTest("IPv6 loopback (::1) unavailable in this container")

        be6 = RecordingBackendMTA(
            expect_proxy=True, allow_xforward=True, bind_host="::1", ipv6=True
        )
        h6 = MopherProxyHarness(
            self.tmp.name, "ipv6",
            f'listen_socket = "inet:{p6}@::1"\n'
            f'backend_socket = "inet:{be6.port}@::1"\n'
            f'backend_proxy_protocol = 1\n'
            f'backend_xforward = 1\n',
            "eom accept\n",
            listen_port=p6, listen_host="::1",
        )
        h6.start()
        try:
            cli = RawSMTPClient(p6, host="::1")
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                self.assertEqual(cli.cmd("EHLO [IPv6:::1]")[0], 250)
                self.assertEqual(cli.cmd("MAIL FROM:<v6@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<r6@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("Subject: IPv6\r\n\r\nHello v6\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250)
                cli.cmd("QUIT")
            finally:
                cli.close()

            self.assertEqual(len(be6.messages), 1)
            m = be6.messages[0]
            self.assertTrue(m["proxy_v1"].startswith("PROXY TCP6 ::1 ::1 "), m["proxy_v1"])
            self.assertIn("ADDR=IPV6:::1", m["xforward"])
        finally:
            h6.stop()
            be6.close()


# =============================================================================
# Local DNS Injection Harness (dnsmasq + SERVFAIL responder)
# =============================================================================

class ServfailDNSServer:
    """Minimal UDP DNS server returning RCODE=2 (SERVFAIL) for any query."""

    def __init__(self):
        self.stop_evt = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop_evt.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            # Copy ID and question; set QR=1, RD=copied, RA=1, RCODE=2 (SERVFAIL)
            txid = data[:2]
            rd = data[2] & 0x01
            flags = struct.pack("!H", 0x8082 | (rd << 8))
            qdcount = data[4:6]
            # Extract question section
            pos = 12
            while pos < len(data) and data[pos] != 0:
                pos += 1 + data[pos]
            q_end = min(len(data), pos + 5)
            question = data[12:q_end]
            resp = txid + flags + qdcount + b"\x00\x00\x00\x00\x00\x00" + question
            try:
                self.sock.sendto(resp, addr)
            except OSError:
                pass

    def close(self):
        self.stop_evt.set()
        self.sock.close()
        self.thread.join(timeout=2)


def _pem_pubkey_to_b64(pubkey_path):
    """Extract raw base64 DER body from an openssl PEM public key file."""
    with open(pubkey_path, "r") as f:
        lines = [ln.strip() for ln in f if ln.strip() and not ln.startswith("-----")]
    return "".join(lines)


def _format_dnsmasq_txt(qname, text, chunk_size=180):
    """Format a dnsmasq txt-record directive, splitting >255-byte values into quoted chunks."""
    chunks = [text[i:i + chunk_size] for i in range(0, len(text), chunk_size)] or [""]
    quoted = ",".join(f'"{c}"' for c in chunks)
    return f"txt-record={qname},{quoted}"


class DnsmasqHarness:
    """
    Runs an isolated dnsmasq instance on 127.0.0.1:53 and points /etc/resolv.conf
    to it for the duration of DNS-dependent E2E suites, restoring /etc/resolv.conf on stop.
    """

    def __init__(self, tmpdir, config_lines):
        self.tmpdir = tmpdir
        self.conf_path = os.path.join(tmpdir, "dnsmasq.conf")
        self.proc = None
        self.orig_resolv = None
        self.servfail = ServfailDNSServer()

        base_lines = [
            "port=53",
            "listen-address=127.0.0.1",
            "bind-interfaces",
            "no-resolv",
            "no-hosts",
            "local=/test/",
            "local=/in-addr.arpa/",
            "keep-in-foreground",
            "cache-size=0",
            "user=root",
            "pid-file=",
        ]
        # Replace placeholder {SERVFAIL_PORT} in any caller lines
        rendered = [ln.replace("{SERVFAIL_PORT}", str(self.servfail.port)) for ln in config_lines]
        with open(self.conf_path, "w") as f:
            f.write("\n".join(base_lines + rendered) + "\n")

    def start(self):
        dnsmasq_bin = shutil.which("dnsmasq")
        if not dnsmasq_bin:
            self.servfail.close()
            raise unittest.SkipTest("dnsmasq binary not installed")

        self.proc = subprocess.Popen(
            [dnsmasq_bin, f"--conf-file={self.conf_path}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Wait until dnsmasq is bound and responding on 127.0.0.1:53
        deadline = time.time() + 5.0
        probe = (
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x04ping\x04test\x00\x00\x01\x00\x01"
        )
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                self.servfail.close()
                raise AssertionError(
                    f"dnsmasq exited early ({self.proc.returncode})\nSTDOUT:\n{out}\nSTDERR:\n{err}"
                )
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(0.2)
                    s.sendto(probe, ("127.0.0.1", 53))
                    resp, _ = s.recvfrom(512)
                    if resp[:2] == b"\x12\x34":
                        break
            except OSError:
                time.sleep(0.05)
        else:
            self.stop()
            raise AssertionError("Timed out waiting for dnsmasq on 127.0.0.1:53")

        # Point system resolver at local dnsmasq (preserving original contents)
        with open("/etc/resolv.conf", "r") as f:
            self.orig_resolv = f.read()
        with open("/etc/resolv.conf", "w") as f:
            f.write("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")

    def stop(self):
        if self.orig_resolv is not None:
            try:
                with open("/etc/resolv.conf", "w") as f:
                    f.write(self.orig_resolv)
            except OSError:
                pass
            self.orig_resolv = None
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.communicate(timeout=5)
            self.proc = None
        self.servfail.close()


def _build_standard_dns_zone(tmpdir):
    """
    Generate RSA-2048 keys for DKIM/ARC tests and return (keys_dict, dnsmasq_lines).
    Uses Linux 127.0.0.x loopback addresses (none of which are in /etc/hosts) so
    glibc getnameinfo/getaddrinfo and res_nquery always hit dnsmasq on 127.0.0.1:53:
      - 127.0.0.10: Valid FCrDNS (mail.good-rdns.test), SPF-authorized, clean DNSBL
      - 127.0.0.11: Forged PTR (spoofed.forged-rdns.test -> A 127.0.0.99 != 127.0.0.11)
      - 127.0.0.12: Missing PTR (NXDOMAIN -> client_resolve=FAIL)
      - 127.0.0.13: DNSBL-listed (13.0.0.127.rbl.mopher.test -> 127.0.0.2), valid FCrDNS
      - 127.0.0.15: Unauthorized external IP (SPF fail, valid FCrDNS ext.unauth.test)
      - 127.0.0.16: PTR SERVFAIL (client_resolve=TEMP)
    """
    keys = {}
    for tag in ("dkim", "dmarc", "proxy_sign", "arc"):
        priv = os.path.join(tmpdir, f"{tag}.key")
        pub = os.path.join(tmpdir, f"{tag}.pub")
        run_cmd(["openssl", "genrsa", "-out", priv, "2048"])
        run_cmd(["openssl", "rsa", "-in", priv, "-pubout", "-out", pub])
        keys[f"{tag}_priv"] = priv
        keys[f"{tag}_pub"] = pub
        keys[f"{tag}_b64"] = _pem_pubkey_to_b64(pub)

    lines = [
        # FCrDNS & forward records
        "host-record=mail.good-rdns.test,127.0.0.10",
        "ptr-record=11.0.0.127.in-addr.arpa,spoofed.forged-rdns.test",
        "address=/spoofed.forged-rdns.test/127.0.0.99",
        # 127.0.0.12 intentionally has NO PTR record -> NXDOMAIN (FAIL)
        "host-record=listed.spammer.test,127.0.0.13",
        "host-record=ext.unauth.test,127.0.0.15",
        "server=/16.0.0.127.in-addr.arpa/127.0.0.1#{SERVFAIL_PORT}",

        # DNSBL zones
        "address=/13.0.0.127.rbl.mopher.test/127.0.0.2",
        "address=/13.0.0.127.rbl2.mopher.test/127.0.0.4",

        # SPF records (all outcomes & mechanisms)
        _format_dnsmasq_txt("mail.good-rdns.test", "v=spf1 a -all"),
        _format_dnsmasq_txt("spf-pass.test", "v=spf1 ip4:127.0.0.10 -all"),
        _format_dnsmasq_txt("spf-include.test", "v=spf1 include:spf-pass.test -all"),
        "mx-host=spf-mx.test,mail.good-rdns.test,10",
        _format_dnsmasq_txt("spf-mx.test", "v=spf1 mx -all"),
        _format_dnsmasq_txt("spf-softfail.test", "v=spf1 ip4:127.0.0.99 ~all"),
        _format_dnsmasq_txt("spf-neutral.test", "v=spf1 ?all"),
        _format_dnsmasq_txt("spf-permerror.test", "v=spf1 invalid_mechanism_xyz"),
        "server=/spf-tempfail.test/127.0.0.1#{SERVFAIL_PORT}",

        # DKIM DNS keys (valid, revoked, outbound proxy-signing)
        _format_dnsmasq_txt(
            "sel1._domainkey.dkim-ok.test",
            f"v=DKIM1; k=rsa; p={keys['dkim_b64']}",
        ),
        _format_dnsmasq_txt("revoked._domainkey.dkim-ok.test", "v=DKIM1; k=rsa; p="),
        _format_dnsmasq_txt(
            "s2026._domainkey.proxy-sign.test",
            f"v=DKIM1; k=rsa; p={keys['proxy_sign_b64']}",
        ),

        # DMARC domains (reject, subdomain sp=reject, strict alignment, DKIM-aligned)
        _format_dnsmasq_txt("dmarc-reject.test", "v=spf1 ip4:127.0.0.10 -all"),
        _format_dnsmasq_txt(
            "_dmarc.dmarc-reject.test",
            "v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r; rua=mailto:dmarc@dmarc-reject.test",
        ),
        _format_dnsmasq_txt(
            "dk1._domainkey.dmarc-reject.test",
            f"v=DKIM1; k=rsa; p={keys['dmarc_b64']}",
        ),
        _format_dnsmasq_txt("sub.dmarc-strict.test", "v=spf1 ip4:127.0.0.10 -all"),
        _format_dnsmasq_txt(
            "_dmarc.dmarc-strict.test",
            "v=DMARC1; p=quarantine; adkim=s; aspf=s",
        ),
        _format_dnsmasq_txt("corp.test", "v=spf1 ip4:127.0.0.10 -all"),
        _format_dnsmasq_txt("_dmarc.corp.test", "v=DMARC1; p=reject; aspf=r; adkim=r"),

        # ARC sealing public key for hop1.test
        _format_dnsmasq_txt(
            "arc1._domainkey.hop1.test",
            f"v=DKIM1; k=rsa; p={keys['arc_b64']}",
        ),
    ]
    return keys, lines


# =============================================================================
# Suite 4: DNS-Based Features E2E (FCrDNS, DNSBL, SPF, DKIM, DMARC, ARC)
# =============================================================================

class TestDNSFeaturesE2E(unittest.TestCase):
    """
    Full two-sided E2E verification of all DNS-dependent mopherd features
    using an isolated local dnsmasq resolver and 127.0.0.x loopback peers.
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_dns_")
        cls.keys, dns_lines = _build_standard_dns_zone(cls.tmp.name)
        cls.dns = DnsmasqHarness(cls.tmp.name, dns_lines)
        cls.dns.start()

        cls.backend = RecordingBackendMTA(allow_xforward=True)
        cls.listen_port = get_free_port()

        conf = f"""
listen_socket = "inet:{cls.listen_port}@127.0.0.1"
backend_socket = "inet:{cls.backend.port}@127.0.0.1"
backend_xforward = 1
dnsbl[bl_rbl] = "rbl.mopher.test"
dnsbl[bl_clean] = "clean.mopher.test"
authserv_id = "proxy.mopher.test"
auth_results_header = 1
"""
        acl = """
connect client_resolve == "FORGED" && envfrom_reject_never_hit == 0 continue
helo continue
envfrom continue
envrcpt envrcpt_addr == "reject-forged@example.org" && client_resolve == "FORGED" reject reply "550" xcode "5.7.1" message "Forged reverse DNS"
envrcpt envrcpt_addr == "reject-rbl@example.org" && !(bl_rbl is null) && "bl_rbl" in dnsbl reject reply "550" xcode "5.7.1" message "Listed in RBL"
envrcpt continue
eom envrcpt_addr == "enforce-dmarc@example.org" && dmarc == DMARC_FAIL && dmarc_disposition == DMARC_POLICY_REJECT reject reply "550" xcode "5.7.1" message "DMARC policy reject"
eom add header "X-DNS-Host" value hostname
eom add header "X-DNS-Resolve" value client_resolve
eom add header "X-DNS-Origin" value origin
eom add header "X-DNS-HeloMatch" value ((hostname == helo) ? "MATCH" : "MISMATCH")
eom !(bl_rbl is null) add header "X-DNS-RBL" value cast(STRING, bl_rbl)
eom add header "X-DNS-SPF" value spf
eom add header "X-DNS-SPF-Helo" value spf_helo
eom add header "X-DNS-DKIM" value dkim
eom strlen(dkim_domain) > 0 add header "X-DNS-DKIM-Dom" value dkim_domain
eom add header "X-DNS-DKIM-Valid" value cast(STRING, dkim_valid)
eom add header "X-DNS-DMARC" value dmarc
eom add header "X-DNS-DMARC-Pol" value dmarc_policy
eom add header "X-DNS-DMARC-Disp" value dmarc_disposition
eom add header "X-DNS-DMARC-PolDom" value dmarc_policy_domain
eom add header "X-DNS-DMARC-SpfAl" value cast(STRING, dmarc_spf_aligned)
eom add header "X-DNS-DMARC-DkimAl" value cast(STRING, dmarc_dkim_aligned)
eom add header "X-DNS-ARC" value arc
eom add header "X-DNS-ARC-Len" value cast(STRING, arc_chain_len)
eom accept
"""
        # Keep connect rule clean (avoid undefined symbol)
        acl = acl.replace(
            'connect client_resolve == "FORGED" && envfrom_reject_never_hit == 0 continue\n',
            'connect continue\n',
        )
        cls.harness = MopherProxyHarness(
            cls.tmp.name, "dns_main", conf, acl,
            listen_port=cls.listen_port, rdns_lookup=1,
        )
        cls.harness.start()

    @classmethod
    def tearDownClass(cls):
        cls.harness.stop()
        cls.backend.close()
        cls.dns.stop()
        cls.tmp.cleanup()

    def setUp(self):
        self.backend.reset_records()

    def _send_from_ip(self, src_ip, helo, mail_from, rcpt_to, raw_msg, port=None):
        p = port or self.listen_port
        cli = RawSMTPClient(p, source_address=(src_ip, 0))
        try:
            self.assertEqual(cli.read_reply()[0], 220)
            self.assertEqual(cli.cmd(f"EHLO {helo}")[0], 250)
            self.assertEqual(cli.cmd(f"MAIL FROM:<{mail_from}>")[0], 250)
            c, l = cli.cmd(f"RCPT TO:<{rcpt_to}>")
            if c != 250:
                cli.cmd("QUIT")
                return c, l
            self.assertEqual(cli.cmd("DATA")[0], 354)
            if isinstance(raw_msg, str):
                raw_msg = raw_msg.encode("utf-8")
            cli.send_raw(raw_msg + b".\r\n")
            c, l = cli.read_reply()
            cli.cmd("QUIT")
            return c, l
        finally:
            cli.close()

    def test_01_fcrdns_ok_forged_fail_temp_and_helo_ptr_mismatch(self):
        """FCrDNS OK, FORGED (PTR!=A), FAIL (NXDOMAIN), TEMP (SERVFAIL), and PTR!=HELO detection."""
        # 1. Valid FCrDNS + HELO matches PTR
        c, _ = self._send_from_ip(
            "127.0.0.10", "mail.good-rdns.test", "u@spf-pass.test", "ok@example.org",
            "From: u@spf-pass.test\r\nSubject: FCrDNS OK\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-Host: mail.good-rdns.test\r\n", hdrs)
        self.assertIn("X-DNS-Resolve: OK\r\n", hdrs)
        self.assertIn("X-DNS-Origin: good-rdns.test\r\n", hdrs)
        self.assertIn("X-DNS-HeloMatch: MATCH\r\n", hdrs)

        # 2. Valid FCrDNS, but HELO does NOT match PTR hostname
        c, _ = self._send_from_ip(
            "127.0.0.10", "different-helo.other.test", "u@spf-pass.test", "ok@example.org",
            "From: u@spf-pass.test\r\nSubject: PTR Mismatch\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-Resolve: OK\r\n", hdrs)
        self.assertIn("X-DNS-HeloMatch: MISMATCH\r\n", hdrs)

        # 3. FORGED PTR (127.0.0.11 -> spoofed.forged-rdns.test -> 127.0.0.99)
        c, _ = self._send_from_ip(
            "127.0.0.11", "spoofed.forged-rdns.test", "u@spf-none.test", "ok@example.org",
            "From: u@spf-none.test\r\nSubject: Forged\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-Host: spoofed.forged-rdns.test\r\n", hdrs)
        self.assertIn("X-DNS-Resolve: FORGED\r\n", hdrs)

        # ACL rejects FORGED PTR at envrcpt with 0 backend connections!
        self.backend.reset_records()
        c, l = self._send_from_ip(
            "127.0.0.11", "spoofed.forged-rdns.test", "u@spf-none.test", "reject-forged@example.org",
            "From: u@spf-none.test\r\nSubject: Forged\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("Forged reverse DNS", l[0])
        self.assertEqual(self.backend.conn_count, 0)

        # 4. Missing PTR (127.0.0.12 -> NXDOMAIN -> FAIL)
        c, _ = self._send_from_ip(
            "127.0.0.12", "noptr.test", "u@spf-none.test", "ok@example.org",
            "From: u@spf-none.test\r\nSubject: NoPTR\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-Host: [127.0.0.12]\r\n", hdrs)
        self.assertIn("X-DNS-Resolve: FAIL\r\n", hdrs)
        self.assertIn("X-DNS-Origin: 127.0.0.12\r\n", hdrs)

        # 5. PTR SERVFAIL (127.0.0.16 -> TEMP)
        c, _ = self._send_from_ip(
            "127.0.0.16", "tempptr.test", "u@spf-none.test", "ok@example.org",
            "From: u@spf-none.test\r\nSubject: TempPTR\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-Resolve: TEMP\r\n", hdrs)

    def test_02_dnsbl_hit_and_miss_via_dnsmasq(self):
        """DNSBL query returns 127.0.0.2 for listed IP 127.0.0.13 and null for clean IP 127.0.0.10."""
        # Clean IP passes even on reject-rbl recipient
        c, _ = self._send_from_ip(
            "127.0.0.10", "mail.good-rdns.test", "u@spf-pass.test", "reject-rbl@example.org",
            "From: u@spf-pass.test\r\nSubject: CleanIP\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        self.assertNotIn(b"X-DNS-RBL:", self.backend.messages[-1]["headers_raw"])

        # Listed IP rejected at envrcpt with 0 backend connections!
        self.backend.reset_records()
        c, l = self._send_from_ip(
            "127.0.0.13", "listed.spammer.test", "u@spf-none.test", "reject-rbl@example.org",
            "From: u@spf-none.test\r\nSubject: RBL\r\n\r\nSpam\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("Listed in RBL", l[0])
        self.assertEqual(self.backend.conn_count, 0)

        # Listed IP on non-reject recipient gets X-DNS-RBL: 127.0.0.2 header
        c, _ = self._send_from_ip(
            "127.0.0.13", "listed.spammer.test", "u@spf-none.test", "ok@example.org",
            "From: u@spf-none.test\r\nSubject: RBL Tag\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        self.assertIn(b"X-DNS-RBL: 127.0.0.2\r\n", self.backend.messages[-1]["headers_raw"])

    def test_03_spf_mechanisms_all_outcomes_and_helo_null_sender(self):
        """SPF pass (ip4/include/mx/helo-a), fail, softfail, neutral, none, permerror, temperror."""
        cases = [
            ("127.0.0.10", "mail.good-rdns.test", "u@spf-pass.test", "pass"),
            ("127.0.0.15", "ext.unauth.test", "u@spf-pass.test", "fail"),
            ("127.0.0.10", "mail.good-rdns.test", "u@spf-include.test", "pass"),
            ("127.0.0.10", "mail.good-rdns.test", "u@spf-mx.test", "pass"),
            ("127.0.0.15", "ext.unauth.test", "u@spf-mx.test", "fail"),
            ("127.0.0.10", "mail.good-rdns.test", "u@spf-softfail.test", "softfail"),
            ("127.0.0.10", "mail.good-rdns.test", "u@spf-neutral.test", "neutral"),
            ("127.0.0.10", "mail.good-rdns.test", "u@spf-none.test", "none"),
            ("127.0.0.10", "mail.good-rdns.test", "u@spf-permerror.test", "permerror"),
            ("127.0.0.10", "mail.good-rdns.test", "u@spf-tempfail.test", "temperror"),
            # Null bounce sender evaluates HELO SPF (mail.good-rdns.test -> v=spf1 a -all)
            ("127.0.0.10", "mail.good-rdns.test", "", "pass"),
            ("127.0.0.15", "mail.good-rdns.test", "", "fail"),
        ]
        for src_ip, helo, mfrom, exp_spf in cases:
            c, l = self._send_from_ip(
                src_ip, helo, mfrom, "ok@example.org",
                f"From: {mfrom or 'mailer-daemon@mail.good-rdns.test'}\r\nSubject: SPF {exp_spf}\r\n\r\nHi\r\n",
            )
            self.assertEqual(c, 250, f"SPF case {mfrom} from {src_ip}: {c} {l}")
            hdrs = self.backend.messages[-1]["headers_raw"].decode()
            self.assertIn(
                f"X-DNS-SPF: {exp_spf}\r\n", hdrs,
                f"Expected spf={exp_spf} for {mfrom} from {src_ip}, got headers:\n{hdrs}",
            )

    def test_04_dkim_verify_revoked_tampered_and_outbound_sign(self):
        """DKIM pass, body-tampered fail, revoked selector, missing selector, and mopherd dkim_sign=1."""
        body = b"Verified DKIM body via live dnsmasq.\r\n"
        hdrs = [("From", "alice@dkim-ok.test"), ("To", "ok@example.org"), ("Subject", "DKIM Live")]
        sig = _dkim_sign_simple_simple(
            self.tmp.name, self.keys["dkim_priv"], hdrs, body,
            domain="dkim-ok.test", selector="sel1",
        )
        signed_msg = (
            sig.encode("ascii") + b"\r\n"
            + b"".join(f"{k}: {v}\r\n".encode("ascii") for k, v in hdrs)
            + b"\r\n" + body
        )

        # 1. Valid DKIM signature verified against dnsmasq
        c, _ = self._send_from_ip("127.0.0.10", "mail.good-rdns.test", "alice@dkim-ok.test", "ok@example.org", signed_msg)
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-DKIM: pass\r\n", h)
        self.assertIn("X-DNS-DKIM-Dom: dkim-ok.test\r\n", h)
        self.assertIn("X-DNS-DKIM-Valid: 1\r\n", h)
        self.assertIn("Authentication-Results: proxy.mopher.test;", h)
        self.assertIn("dkim=pass", h)

        # 2. Tampered body -> dkim=fail
        tampered = signed_msg + b"TAMPERED!\r\n"
        c, _ = self._send_from_ip("127.0.0.10", "mail.good-rdns.test", "alice@dkim-ok.test", "ok@example.org", tampered)
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-DKIM: fail\r\n", h)
        self.assertIn("X-DNS-DKIM-Valid: 0\r\n", h)

        # 3. Revoked selector (p=) -> must NOT pass
        sig_rev = _dkim_sign_simple_simple(
            self.tmp.name, self.keys["dkim_priv"], hdrs, body,
            domain="dkim-ok.test", selector="revoked",
        )
        rev_msg = (
            sig_rev.encode("ascii") + b"\r\n"
            + b"".join(f"{k}: {v}\r\n".encode("ascii") for k, v in hdrs)
            + b"\r\n" + body
        )
        c, _ = self._send_from_ip("127.0.0.10", "mail.good-rdns.test", "alice@dkim-ok.test", "ok@example.org", rev_msg)
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertNotIn("X-DNS-DKIM: pass\r\n", h)
        self.assertIn("X-DNS-DKIM-Valid: 0\r\n", h)

        # 4. Outbound mopherd dkim_sign = 1 -> verify signed message by relaying through verifying proxy!
        be_sign = RecordingBackendMTA(allow_xforward=False)
        p_sign = get_free_port()
        h_sign = MopherProxyHarness(
            self.tmp.name, "dkim_signer",
            f'listen_socket = "inet:{p_sign}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_sign.port}@127.0.0.1"\n'
            f'add_received_header = 0\n'
            f'mopher_header = 0\n'
            f'dkim_sign = 1\n'
            f'dkim_domain = "proxy-sign.test"\n'
            f'dkim_selector = "s2026"\n'
            f'dkim_key = "{self.keys["proxy_sign_priv"]}"\n',
            "eom accept\n", listen_port=p_sign, rdns_lookup=0,
        )
        h_sign.start()
        try:
            c, _ = self._send_from_ip(
                "127.0.0.10", "mail.good-rdns.test", "u@proxy-sign.test", "ok@example.org",
                "From: u@proxy-sign.test\r\nTo: ok@example.org\r\nSubject: Outbound Sign\r\n\r\nHello signed!\r\n",
                port=p_sign,
            )
            self.assertEqual(c, 250)
            self.assertEqual(len(be_sign.messages), 1)
            outbound_raw = be_sign.messages[0]["raw"]
            self.assertIn(b"DKIM-Signature:", outbound_raw)

            # Feed mopherd's own signed message into our verifying mopherd -> MUST verify dkim=pass via dnsmasq!
            c2, _ = self._send_from_ip(
                "127.0.0.10", "mail.good-rdns.test", "u@proxy-sign.test", "ok@example.org",
                outbound_raw,
            )
            self.assertEqual(c2, 250)
            vh = self.backend.messages[-1]["headers_raw"].decode()
            self.assertIn("X-DNS-DKIM: pass\r\n", vh)
            self.assertIn("X-DNS-DKIM-Dom: proxy-sign.test\r\n", vh)
        finally:
            h_sign.stop()
            be_sign.close()

    def test_05_dmarc_alignment_policies_subdomain_and_strict_mode(self):
        """DMARC pass (SPF aligned / DKIM aligned), reject on unaligned/fail, sp=reject fallback, aspf=s."""
        # 1. Aligned SPF pass -> dmarc=pass
        c, _ = self._send_from_ip(
            "127.0.0.10", "mail.good-rdns.test", "u@dmarc-reject.test", "enforce-dmarc@example.org",
            "From: u@dmarc-reject.test\r\nSubject: DMARC Pass\r\n\r\nOk\r\n",
        )
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-DMARC: pass\r\n", h)
        self.assertIn("X-DNS-DMARC-SpfAl: 1\r\n", h)

        # 2. Unauthorized IP (SPF fail, no DKIM) -> DMARC p=reject -> 550 & 0 backend DATA
        self.backend.reset_records()
        c, l = self._send_from_ip(
            "127.0.0.15", "ext.unauth.test", "u@dmarc-reject.test", "enforce-dmarc@example.org",
            "From: u@dmarc-reject.test\r\nSubject: Spoof\r\n\r\nFake\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("DMARC policy reject", l[0])
        self.assertEqual(len(self.backend.messages), 0)
        self.assertEqual(self.backend.connections[0]["data_count"], 0)

        # 3. SPF passes for spf-pass.test, but From: claims dmarc-reject.test -> UNALIGNED -> rejected!
        self.backend.reset_records()
        c, l = self._send_from_ip(
            "127.0.0.10", "mail.good-rdns.test", "u@spf-pass.test", "enforce-dmarc@example.org",
            "From: ceo@dmarc-reject.test\r\nSubject: Unaligned\r\n\r\nPhish\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("DMARC policy reject", l[0])
        self.assertEqual(len(self.backend.messages), 0)

        # 4. SPF fails (127.0.0.15), but aligned DKIM signature for dmarc-reject.test passes -> DMARC PASS!
        body = b"Forwarded with valid DKIM.\r\n"
        hdrs = [("From", "u@dmarc-reject.test"), ("To", "enforce-dmarc@example.org"), ("Subject", "DKIM Rescue")]
        sig = _dkim_sign_simple_simple(
            self.tmp.name, self.keys["dmarc_priv"], hdrs, body,
            domain="dmarc-reject.test", selector="dk1",
        )
        dkim_msg = (
            sig.encode("ascii") + b"\r\n"
            + b"".join(f"{k}: {v}\r\n".encode("ascii") for k, v in hdrs)
            + b"\r\n" + body
        )
        c, _ = self._send_from_ip(
            "127.0.0.15", "ext.unauth.test", "fwd@spf-none.test", "enforce-dmarc@example.org", dkim_msg,
        )
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-DMARC: pass\r\n", h)
        self.assertIn("X-DNS-DMARC-SpfAl: 0\r\n", h)
        self.assertIn("X-DNS-DMARC-DkimAl: 1\r\n", h)

        # 5. Subdomain organizational fallback (From: sub.dmarc-reject.test -> _dmarc.dmarc-reject.test sp=reject)
        self.backend.reset_records()
        c, l = self._send_from_ip(
            "127.0.0.15", "ext.unauth.test", "u@sub.dmarc-reject.test", "enforce-dmarc@example.org",
            "From: u@sub.dmarc-reject.test\r\nSubject: SubReject\r\n\r\nSpoof\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("DMARC policy reject", l[0])

        # 6. Strict SPF alignment (aspf=s): sub.dmarc-strict.test does NOT strictly align with dmarc-strict.test
        c, _ = self._send_from_ip(
            "127.0.0.10", "mail.good-rdns.test", "u@sub.dmarc-strict.test", "ok@example.org",
            "From: u@dmarc-strict.test\r\nSubject: StrictFail\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-DNS-SPF: pass\r\n", h)
        self.assertIn("X-DNS-DMARC: fail\r\n", h)
        self.assertIn("X-DNS-DMARC-Disp: quarantine\r\n", h)
        self.assertIn("X-DNS-DMARC-SpfAl: 0\r\n", h)

    def test_06_arc_seal_verify_and_auth_results_header(self):
        """Hop 1 seals ARC (i=1) with live DNS key; Hop 2 verifies ARC pass (and fail on tamper)."""
        be_hop1 = RecordingBackendMTA(allow_xforward=False)
        p_hop1 = get_free_port()
        h_hop1 = MopherProxyHarness(
            self.tmp.name, "arc_sealer",
            f'listen_socket = "inet:{p_hop1}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_hop1.port}@127.0.0.1"\n'
            f'add_received_header = 0\n'
            f'mopher_header = 0\n'
            f'authserv_id = "hop1.test"\n'
            f'auth_results_header = 1\n'
            f'arc_seal = 1\n'
            f'arc_domain = "hop1.test"\n'
            f'arc_selector = "arc1"\n'
            f'arc_key = "{self.keys["arc_priv"]}"\n',
            "eom accept\n", listen_port=p_hop1, rdns_lookup=0,
        )
        h_hop1.start()
        try:
            c, _ = self._send_from_ip(
                "127.0.0.10", "mail.good-rdns.test", "u@spf-pass.test", "ok@example.org",
                "From: u@spf-pass.test\r\nTo: ok@example.org\r\nSubject: ARC Chain\r\n\r\nSealed body.\r\n",
                port=p_hop1,
            )
            self.assertEqual(c, 250)
            sealed_raw = be_hop1.messages[0]["raw"]
            for hdr_name in (b"ARC-Seal:", b"ARC-Message-Signature:", b"ARC-Authentication-Results:", b"Authentication-Results:"):
                self.assertIn(hdr_name, sealed_raw)

            # Relay sealed message to Hop 2 (self.harness) -> verifies arc=pass via dnsmasq
            c2, _ = self._send_from_ip(
                "127.0.0.10", "mail.good-rdns.test", "u@spf-pass.test", "ok@example.org",
                sealed_raw,
            )
            self.assertEqual(c2, 250)
            vh = self.backend.messages[-1]["headers_raw"].decode()
            self.assertIn("X-DNS-ARC: pass\r\n", vh)
            self.assertIn("X-DNS-ARC-Len: 1\r\n", vh)

            # Tamper with sealed body -> Hop 2 verifies arc=fail
            c3, _ = self._send_from_ip(
                "127.0.0.10", "mail.good-rdns.test", "u@spf-pass.test", "ok@example.org",
                sealed_raw + b"MUTATED\r\n",
            )
            self.assertEqual(c3, 250)
            vh2 = self.backend.messages[-1]["headers_raw"].decode()
            self.assertIn("X-DNS-ARC: fail\r\n", vh2)
        finally:
            h_hop1.stop()
            be_hop1.close()


# =============================================================================
# Suite 5: Known MTA Attack Defenses (known-attacks-against-mtas-2011-2026.md)
# =============================================================================

class TestMTAAttackDefenses(unittest.TestCase):
    """
    Tests covering relevant attack classes from known-attacks-against-mtas-2011-2026.md:
    parser/NUL/command-injection fuzzing (#01-#03), hostile backend replies (#04),
    sender identity confusion & forged Authentication-Results (#07-#08),
    DKIM replay vs reputation (#10), STARTTLS downgrade & hostname redirection (#11-#12),
    STARTTLS session transition confusion (#13), and DoS/Slowloris/flooding (#21-#25).
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_attacks_")
        cls.pki = generate_pki(cls.tmp.name)
        cls.keys, dns_lines = _build_standard_dns_zone(cls.tmp.name)
        cls.dns = DnsmasqHarness(cls.tmp.name, dns_lines)
        cls.dns.start()

        cls.backend = RecordingBackendMTA(allow_xforward=True)
        cls.listen_port = get_free_port()

        conf = f"""
listen_socket = "inet:{cls.listen_port}@127.0.0.1"
backend_socket = "inet:{cls.backend.port}@127.0.0.1"
tls_cert = "{cls.pki['srv_crt']}"
tls_key = "{cls.pki['srv_key']}"
dnsbl[bl_rbl] = "rbl.mopher.test"
authserv_id = "proxy.mopher.test"
auth_results_header = 1
header_max_size = 8192
message_max_size = 16384
"""
        acl = """
# Attack #13 test: pre-TLS HELO accept MUST NOT bypass post-TLS envfrom reject!
helo helo == "pre-tls-allow.test" accept
helo continue

envfrom envfrom_addr == "blocked-after-tls@bad.test" reject reply "550" xcode "5.7.1" message "Blocked post-TLS sender"
envfrom continue

# Attack #10 test: DKIM replay from RBL-listed IP must still be blocked
envrcpt !(bl_rbl is null) && envrcpt_addr == "rbl-protected@example.org" reject reply "550" xcode "5.7.1" message "RBL blocks DKIM replay"
envrcpt continue

# Attack #08: strip forged inbound Authentication-Results claiming our authserv_id
eom delete header "Authentication-Results"
# Attack #07: reject ambiguous/conflicting multiple From: domains (dmarc == permerror)
eom dmarc == DMARC_PERMERROR reject reply "550" xcode "5.7.1" message "Ambiguous From header rejected"
# Attack #07/#08/#16: reject DMARC fail with p=reject regardless of forged headers
eom dmarc == DMARC_FAIL && dmarc_disposition == DMARC_POLICY_REJECT reject reply "550" xcode "5.7.1" message "DMARC reject"
eom add header "X-Atk-DMARC-Dom" value dmarc_domain
eom add header "X-Atk-DMARC" value dmarc
eom !(helo is null) add header "X-Atk-Helo" value helo
eom accept
"""
        cls.harness = MopherProxyHarness(
            cls.tmp.name, "attacks", conf, acl,
            listen_port=cls.listen_port, rdns_lookup=1,
        )
        cls.harness.start()

    @classmethod
    def tearDownClass(cls):
        cls.harness.stop()
        cls.backend.close()
        cls.dns.stop()
        cls.tmp.cleanup()

    def setUp(self):
        self.backend.reset_records()
        self.backend.raw_banner_override = None
        self.backend.infinite_multiline_rcpt = False

    def test_01_parser_fuzzing_nul_bytes_and_shell_metachars(self):
        """Attacks #01-#03: Embedded NUL bytes, oversized commands, shell metachars, deep RFC5322 comments."""
        marker = os.path.join(self.tmp.name, "pwned_marker")

        # 1. Embedded NUL bytes in commands rejected 501 (0 backend conns)
        cli = RawSMTPClient(self.listen_port, source_address=("127.0.0.10", 0))
        try:
            cli.read_reply()
            cli.send_raw(b"EHLO foo\x00bar.test\r\n")
            self.assertEqual(cli.read_reply()[0], 501)
            self.assertEqual(cli.cmd("EHLO mail.good-rdns.test")[0], 250)
            cli.send_raw(b"MAIL FROM:<a@b.test>\x00garbage\r\n")
            self.assertEqual(cli.read_reply()[0], 501)
            # Oversized command line (> 8192 bytes) -> 500 Line too long, session stays safe
            cli.send_raw(b"EHLO " + (b"x" * 9000) + b"\r\n")
            self.assertEqual(cli.read_reply()[0], 500)
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(self.backend.conn_count, 0)

        # 2. Shell metacharacter payloads (CVE-2019-10149 / CVE-2020-7247) treated purely as data
        shell_addrs = [
            f'"${{run{{/bin/touch {marker}}}}}"@spf-none.test',
            f'";touch {marker};"@spf-none.test',
            f'"`touch {marker}`"@spf-none.test',
        ]
        for addr in shell_addrs:
            cli = RawSMTPClient(self.listen_port, source_address=("127.0.0.10", 0))
            try:
                cli.read_reply()
                cli.cmd("EHLO mail.good-rdns.test")
                c_mail, _ = cli.cmd(f"MAIL FROM:<{addr}>")
                if c_mail == 250:
                    self.assertEqual(cli.cmd("RCPT TO:<ok@example.org>")[0], 250)
                    self.assertEqual(cli.cmd("DATA")[0], 354)
                    # Also include deeply nested RFC 5322 comments in From: header
                    nested = "(" * 40 + "comment" + ")" * 40
                    cli.send_raw(f"From: {nested} u@spf-pass.test\r\nSubject: Fuzz\r\n\r\nHi\r\n.\r\n")
                    self.assertEqual(cli.read_reply()[0], 250)
                cli.cmd("QUIT")
            finally:
                cli.close()
        self.assertFalse(os.path.exists(marker), "Shell metacharacter caused command execution!")

    def test_02_hostile_backend_reply_attacks(self):
        """Attack #04 (CVE-2020-8794): Malformed, oversized, and infinite-multiline backend replies."""
        # A. Malformed non-numeric banner
        self.backend.raw_banner_override = b"NOT_A_VALID_SMTP_BANNER\r\n"
        cli = RawSMTPClient(self.listen_port, source_address=("127.0.0.10", 0))
        try:
            cli.read_reply()
            cli.cmd("EHLO mail.good-rdns.test")
            cli.cmd("MAIL FROM:<u@spf-pass.test>")
            c, _ = cli.cmd("RCPT TO:<ok@example.org>")
            self.assertEqual(c, 451)
            cli.cmd("QUIT")
        finally:
            cli.close()

        # B. Oversized banner line (> 9000 bytes)
        self.backend.raw_banner_override = b"220 " + (b"B" * 9500) + b"\r\n"
        cli = RawSMTPClient(self.listen_port, source_address=("127.0.0.10", 0))
        try:
            cli.read_reply()
            cli.cmd("EHLO mail.good-rdns.test")
            cli.cmd("MAIL FROM:<u@spf-pass.test>")
            c, _ = cli.cmd("RCPT TO:<ok@example.org>")
            self.assertEqual(c, 451)
            cli.cmd("QUIT")
        finally:
            cli.close()

        # C. Infinite / excessive multiline reply (> 128 lines on RCPT TO)
        self.backend.raw_banner_override = None
        self.backend.infinite_multiline_rcpt = True
        cli = RawSMTPClient(self.listen_port, source_address=("127.0.0.10", 0))
        try:
            cli.read_reply()
            cli.cmd("EHLO mail.good-rdns.test")
            cli.cmd("MAIL FROM:<u@spf-pass.test>")
            c, _ = cli.cmd("RCPT TO:<ok@example.org>")
            self.assertEqual(c, 451)
            cli.cmd("QUIT")
        finally:
            cli.close()

    def test_03_sender_identity_confusion_and_forged_auth_results(self):
        """Attacks #07, #08: Multi-From confusion, comment/display-name spoofing, forged Auth-Results."""
        def send_msg(src_ip, mfrom, raw):
            cli = RawSMTPClient(self.listen_port, source_address=(src_ip, 0))
            try:
                cli.read_reply()
                cli.cmd("EHLO mail.good-rdns.test")
                self.assertEqual(cli.cmd(f"MAIL FROM:<{mfrom}>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<ok@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw(raw + ".\r\n")
                c, l = cli.read_reply()
                cli.cmd("QUIT")
                return c, l
            finally:
                cli.close()

        # 1. Multiple From: headers with conflicting domains -> DMARC permerror -> rejected 550!
        c, l = send_msg(
            "127.0.0.10", "u@spf-pass.test",
            "From: ceo@dmarc-reject.test\r\nFrom: attacker@spf-pass.test\r\nSubject: MultiFrom\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("Ambiguous From header", l[0])
        self.assertEqual(len(self.backend.messages), 0)

        # 2. Multiple mailboxes in a single From: header -> DMARC permerror -> rejected 550!
        c, l = send_msg(
            "127.0.0.10", "u@spf-pass.test",
            "From: ceo@dmarc-reject.test, attacker@spf-pass.test\r\nSubject: MultiMB\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("Ambiguous From header", l[0])

        # 3. Display-name & RFC5322 comment spoofing: real mailbox is spf-pass.test, NOT dmarc-reject.test
        c, _ = send_msg(
            "127.0.0.10", "u@spf-pass.test",
            'From: "ceo@dmarc-reject.test" (admin@dmarc-reject.test) <real@spf-pass.test>\r\n'
            "Subject: CommentSpoof\r\n\r\nHi\r\n",
        )
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-Atk-DMARC-Dom: spf-pass.test\r\n", h)

        # 4. Attack #08: Forged inbound Authentication-Results claiming spf=pass/dmarc=pass is ignored!
        self.backend.reset_records()
        c, l = send_msg(
            "127.0.0.15", "u@dmarc-reject.test",
            "Authentication-Results: proxy.mopher.test; spf=pass; dkim=pass; dmarc=pass\r\n"
            "From: ceo@dmarc-reject.test\r\nSubject: ForgedAR\r\n\r\nPhish\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("DMARC reject", l[0])
        self.assertEqual(len(self.backend.messages), 0)

        # 5. Attack #08 on accepted message: forged inbound Authentication-Results stripped, real one stamped!
        c, _ = send_msg(
            "127.0.0.15", "u@spf-pass.test",
            "Authentication-Results: proxy.mopher.test; spf=pass; dkim=pass; dmarc=pass\r\n"
            "From: u@spf-pass.test\r\nSubject: StripForgedAR\r\n\r\nOk\r\n",
        )
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        ar_lines = [ln for ln in h.split("\r\n") if ln.lower().startswith("authentication-results:")]
        self.assertEqual(len(ar_lines), 1, f"Forged AR should be stripped, found: {ar_lines}")
        self.assertIn("spf=fail", ar_lines[0], f"Local AR should reflect real spf=fail: {ar_lines[0]}")

    def test_04_dkim_replay_still_subject_to_reputation_controls(self):
        """Attack #10: Valid DKIM signature replayed from DNSBL-listed IP 127.0.0.13 is still blocked."""
        cli = RawSMTPClient(self.listen_port, source_address=("127.0.0.13", 0))
        try:
            cli.read_reply()
            cli.cmd("EHLO listed.spammer.test")
            self.assertEqual(cli.cmd("MAIL FROM:<alice@dkim-ok.test>")[0], 250)
            c, l = cli.cmd("RCPT TO:<rbl-protected@example.org>")
            self.assertEqual(c, 550)
            self.assertIn("RBL blocks DKIM replay", l[0])
            cli.cmd("QUIT")
        finally:
            cli.close()
        self.assertEqual(self.backend.conn_count, 0)

    def test_05_starttls_downgrade_mitm_and_wrong_hostname_cert(self):
        """Attacks #11 & #12: Required backend STARTTLS refuses downgrade & rejects CA-valid wrong-host cert."""
        # A. Attack #11: Backend strips STARTTLS from EHLO -> required mode MUST defer 451 4.7.5
        be_strip = RecordingBackendMTA(allow_starttls=False, allow_xforward=False)
        p1 = get_free_port()
        h1 = MopherProxyHarness(
            self.tmp.name, "atk_downgrade",
            f'listen_socket = "inet:{p1}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_strip.port}@127.0.0.1"\n'
            f'backend_tls = "starttls"\n'
            f'backend_tls_ca = "{self.pki["ca_crt"]}"\n'
            f'backend_tls_verify = 1\n',
            "eom accept\n", listen_port=p1, rdns_lookup=0,
        )
        h1.start()
        try:
            cli = RawSMTPClient(p1)
            try:
                cli.read_reply()
                cli.cmd("EHLO c.test")
                cli.cmd("MAIL FROM:<a@example.com>")
                c, l = cli.cmd("RCPT TO:<b@example.org>")
                self.assertEqual(c, 451)
                self.assertIn("4.7.5", l[0])
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertEqual(len(be_strip.messages), 0)
        finally:
            h1.stop()
            be_strip.close()

        # B. Attack #12: Backend presents a CA-TRUSTED cert for wrong-host.invalid != localhost -> MUST defer 451 4.7.5
        be_wrong = RecordingBackendMTA(
            cert_path=self.pki["wrong_crt"], key_path=self.pki["wrong_key"],
            allow_starttls=True, allow_xforward=False,
        )
        p2 = get_free_port()
        h2 = MopherProxyHarness(
            self.tmp.name, "atk_wronghost",
            f'listen_socket = "inet:{p2}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_wrong.port}@127.0.0.1"\n'
            f'backend_tls = "starttls"\n'
            f'backend_tls_ca = "{self.pki["ca_crt"]}"\n'
            f'backend_tls_sni = "localhost"\n'
            f'backend_tls_verify = 1\n',
            "eom accept\n", listen_port=p2, rdns_lookup=0,
        )
        h2.start()
        try:
            cli = RawSMTPClient(p2)
            try:
                cli.read_reply()
                cli.cmd("EHLO c.test")
                cli.cmd("MAIL FROM:<a@example.com>")
                c, l = cli.cmd("RCPT TO:<b@example.org>")
                self.assertEqual(c, 451, f"CA-valid wrong-host cert must fail verify: {c} {l}")
                self.assertIn("4.7.5", l[0])
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertEqual(len(be_wrong.messages), 0)
        finally:
            h2.stop()
            be_wrong.close()

    def test_06_starttls_session_transition_confusion_clears_helo_and_accept(self):
        """Attack #13 (CVE-2014-3556): Pre-TLS HELO accept & HELO symbol do not survive STARTTLS."""
        ctx = ssl.create_default_context(cafile=self.pki["ca_crt"])
        cli = RawSMTPClient(self.listen_port, source_address=("127.0.0.10", 0))
        try:
            cli.read_reply()
            # Pre-TLS EHLO triggers `helo helo == "pre-tls-allow.test" accept`
            self.assertEqual(cli.cmd("EHLO pre-tls-allow.test")[0], 250)
            cli.starttls(ctx)
            # Post-TLS: skipping EHLO is rejected 503 (RFC 3207 + smtp_require_helo=1)!
            self.assertEqual(cli.cmd("MAIL FROM:<blocked-after-tls@bad.test>")[0], 503)
            # After fresh post-TLS EHLO, pre-TLS accept MUST STILL be cleared so blocked sender is rejected!
            self.assertEqual(cli.cmd("EHLO post-tls.test")[0], 250)
            c, l = cli.cmd("MAIL FROM:<blocked-after-tls@bad.test>")
            self.assertEqual(c, 550, f"Pre-TLS HELO accept leaked across STARTTLS! got {c} {l}")
            self.assertIn("Blocked post-TLS sender", l[0])

            # Also verify stale pre-TLS helo value was replaced with post-TLS helo
            self.assertEqual(cli.cmd("MAIL FROM:<u@spf-pass.test>")[0], 250)
            self.assertEqual(cli.cmd("RCPT TO:<ok@example.org>")[0], 250)
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw("From: u@spf-pass.test\r\nSubject: PostTLS\r\n\r\nOk\r\n.\r\n")
            self.assertEqual(cli.read_reply()[0], 250)
            cli.cmd("QUIT")
        finally:
            cli.close()
        hdrs_raw = self.backend.messages[-1]["headers_raw"]
        self.assertNotIn(b"X-Atk-Helo: pre-tls-allow.test", hdrs_raw)
        self.assertIn(b"X-Atk-Helo: post-tls.test\r\n", hdrs_raw)

    def test_07_global_connection_flood_slowloris_and_storage_limits(self):
        """Attacks #21, #22, #23, #25: Global max_connections, Slowloris smtp_timeout, header/spool limits."""
        be = RecordingBackendMTA(allow_xforward=False)
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "atk_dos",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'max_connections = 3\n'
            f'max_connections_per_ip = 3\n'
            f'smtp_timeout = 2\n'
            f'header_max_size = 1024\n'
            f'message_memory_limit = 512\n'
            f'message_max_size = 4096\n',
            "eom accept\n", listen_port=p, rdns_lookup=0,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            # 1. Attack #21: Global max_connections across distinct IPs (127.0.0.20..22 -> 23 gets 421)
            held = []
            try:
                for ip in ("127.0.0.20", "127.0.0.21", "127.0.0.22"):
                    c = RawSMTPClient(p, source_address=(ip, 0))
                    self.assertEqual(c.read_reply()[0], 220)
                    held.append(c)
                c4 = RawSMTPClient(p, source_address=("127.0.0.23", 0))
                try:
                    code, lines = c4.read_reply()
                    self.assertEqual(code, 421)
                    self.assertIn("Server busy", lines[0])
                finally:
                    c4.close()
            finally:
                for c in held:
                    c.close()
            time.sleep(0.2)

            # 2. Attack #22: Slowloris client stalls mid-command -> timed out after ~2s while fast client succeeds!
            slow = RawSMTPClient(p, source_address=("127.0.0.20", 0), timeout=6.0)
            try:
                self.assertEqual(slow.read_reply()[0], 220)
                slow.send_raw("EHLO stalled-without-crlf")
                # Concurrent fast client completes immediately
                fast = RawSMTPClient(p, source_address=("127.0.0.21", 0))
                try:
                    fast.read_reply()
                    fast.cmd("EHLO fast.test")
                    fast.cmd("MAIL FROM:<a@example.com>")
                    fast.cmd("RCPT TO:<b@example.org>")
                    fast.cmd("DATA")
                    fast.send_raw("Subject: Fast\r\n\r\nQuick\r\n.\r\n")
                    self.assertEqual(fast.read_reply()[0], 250)
                    fast.cmd("QUIT")
                finally:
                    fast.close()
                # Slowloris socket should hit EOF after smtp_timeout (2s)
                t0 = time.monotonic()
                data = slow.sock.recv(1024)
                self.assertEqual(data, b"", "Expected Slowloris connection to be closed on timeout")
                self.assertLess(time.monotonic() - t0, 5.0)
            finally:
                slow.close()

            # 3. Attack #23 & #25: Oversized header (> 1024) rejected 552, spool stays completely empty
            cli = RawSMTPClient(p, source_address=("127.0.0.20", 0))
            try:
                cli.read_reply()
                cli.cmd("EHLO hdrflood.test")
                cli.cmd("MAIL FROM:<a@example.com>")
                cli.cmd("RCPT TO:<b@example.org>")
                self.assertEqual(cli.cmd("DATA")[0], 354)
                big_hdrs = "".join(f"X-Pad-{i:02d}: " + ("P" * 80) + "\r\n" for i in range(20))
                cli.send_raw(big_hdrs + "\r\nBody\r\n.\r\n")
                c, _ = cli.read_reply()
                self.assertEqual(c, 552)
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertEqual(os.listdir(h.spool_dir), [])
        finally:
            h.stop()
            be.close()


# =============================================================================
# Suite 6: Complex Multi-Stage ACL Constellations
# =============================================================================

class TestComplexACLConstellations(unittest.TestCase):
    """
    Tests realistic, complex production ACL pipelines combining:
    - define constants/lists, subroutines (call/return), jump targets
    - arithmetic/float scoring ($risk), ternary (? :), regex (~ / !~), `in`, lower(), strlen(), cast()
    - mTLS relay authorization & cross-tenant sender enforcement (Attacks #14, #15)
    - FCrDNS + DNSBL + SPF + DKIM + DMARC multi-signal scoring
    - stateful greylist (defer -> retry -> visa), counter_relay/origin/domain/penpal,
      and hitlist (subscription bombing & directory harvesting — Attacks #19, #24, #26)
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_acl_")
        cls.pki = generate_pki(cls.tmp.name)
        cls.keys, dns_lines = _build_standard_dns_zone(cls.tmp.name)
        cls.dns = DnsmasqHarness(cls.tmp.name, dns_lines)
        cls.dns.start()

        cls.backend = RecordingBackendMTA(allow_xforward=True)
        cls.listen_port = get_free_port()

        conf = f"""
listen_socket = "inet:{cls.listen_port}@127.0.0.1"
backend_socket = "inet:{cls.backend.port}@127.0.0.1"
backend_xforward = 1
tls_cert = "{cls.pki['srv_crt']}"
tls_key = "{cls.pki['srv_key']}"
tls_ca = "{cls.pki['ca_crt']}"
tls_verify_client = 1
dnsbl[bl_rbl] = "rbl.mopher.test"
hitlist[rcpt_burst] = {{
    keys = ( "envrcpt_addr" ),
    timeout = 60,
    extend = 0
}}
hitlist[ip_rcpt_probes] = {{
    keys = ( "hostaddr_str" ),
    timeout = 60,
    extend = 0
}}
"""
        acl = """
# ---- Constants & Lists ----
define HOSTED_DOMAINS ("corp.test", "hosted.example.org")
define TENANT_A_DOMAINS ("tenant-a.test", "sub.tenant-a.test")
define MTLS_TENANT_A "/CN=client.mopher.test"
define RISK_REJECT 8.0
define RISK_TAG 3.0

# ---- Subroutine: Multi-signal risk scoring ----
score_connect   set $risk = 0.0
score_connect   set $path = "init"
score_connect   client_resolve == "FORGED"            set $risk = $risk + 4.5
score_connect   client_resolve == "FAIL"              set $risk = $risk + 1.5
score_connect   !(bl_rbl is null)                     set $risk = $risk + 5.0
score_connect   return

score_envelope  spf == SPF_FAIL                       set $risk = $risk + 4.0
score_envelope  spf == SPF_SOFTFAIL                   set $risk = $risk + 2.0
score_envelope  spf == SPF_PASS                       set $risk = $risk - 1.0
score_envelope  helo != hostname && client_resolve == "OK" set $risk = $risk + 1.0
score_envelope  return

# ---- Subroutine: Open-relay & Cross-tenant mTLS authorization (Attacks #14 & #15) ----
check_relay     envrcpt_domain in HOSTED_DOMAINS      set $path = "inbound-hosted"
check_relay     envrcpt_domain in HOSTED_DOMAINS      return
check_relay     tls_active == 1 && tls_verify == "OK" && tls_cert_subject == MTLS_TENANT_A && envfrom_domain in TENANT_A_DOMAINS set $path = "outbound-tenant-a"
check_relay     tls_active == 1 && tls_verify == "OK" && tls_cert_subject == MTLS_TENANT_A && envfrom_domain in TENANT_A_DOMAINS return
check_relay     tls_active == 1 && tls_verify == "OK" && tls_cert_subject == MTLS_TENANT_A reject reply "550" xcode "5.7.1" message "Cross-tenant sender domain denied"
check_relay     reject reply "550" xcode "5.7.1" message "Relay access denied"

# ---- Stage: connect ----
connect         set $probes = 0
connect         call score_connect
connect         continue

# ---- Stage: helo ----
helo            continue

# ---- Stage: envfrom ----
envfrom         call score_envelope
envfrom         continue

# ---- Stage: envrcpt ----
envrcpt         set $probes = $probes + 1
envrcpt         call check_relay
# Directory harvesting guard: > 4 recipient attempts in a session from 127.0.0.12 (no-PTR) blocked before backend
envrcpt         client_resolve == "FAIL" && $probes > 4 tempfail reply "450" xcode "4.7.1" message "Recipient probe rate limit exceeded"
# Subscription bombing guard (Attack #26): burst > 3 messages to single victim triggers 451
envrcpt         envrcpt_addr == "victim-bomb@corp.test" && rcpt_burst > 3 tempfail reply "451" xcode "4.7.0" message "Recipient burst rate limit (subscription bombing)"
# Greylisting skipped for established relays (counter_relay >= 1) or outbound mTLS
envrcpt         envrcpt_addr == "greylisted@corp.test" && (counter_relay is null || counter_relay < 1) greylist delay 1s attempts 1 deadline 60s visa 3600s reply "451" xcode "4.7.1" message "Greylisted new relay"
envrcpt         continue

# ---- Stage: eoh ----
eoh             !(subject is null) && lower(subject) ~ ".*(urgent wire|crypto prize).*" set $risk = $risk + 4.0
eoh             continue

# ---- Stage: eom ----
eom             dmarc == DMARC_PASS                   set $risk = $risk - 2.0
eom             dmarc == DMARC_FAIL && dmarc_disposition == DMARC_POLICY_REJECT set $risk = $risk + 9.0
eom             dkim == DKIM_PASS                     set $risk = $risk - 1.5
eom             $risk >= RISK_REJECT                  reject reply "550" xcode "5.7.1" message "Composite risk score exceeded"
eom             jump stamp_and_accept

# ---- Shared jump target: stamp_and_accept ----
stamp_and_accept set $tier = (($risk >= RISK_TAG) ? "SUSPECT" : "CLEAN")
stamp_and_accept add header "X-ACL-Path" value $path
stamp_and_accept add header "X-ACL-Risk" value cast(STRING, $risk)
stamp_and_accept add header "X-ACL-Tier" value $tier
stamp_and_accept add header "X-ACL-RelayCount" value ((counter_relay is null) ? "0" : cast(STRING, counter_relay))
stamp_and_accept add header "X-ACL-PenpalCount" value ((counter_penpal is null) ? "0" : cast(STRING, counter_penpal))
stamp_and_accept !(greylist_delayed is null) && greylist_delayed > 0 add header "X-ACL-Greylist-Delayed" value cast(STRING, greylist_delayed)
stamp_and_accept $tier == "SUSPECT" && !(subject is null) change header "Subject" value "[SUSPECT] " + subject
stamp_and_accept accept
"""
        cls.harness = MopherProxyHarness(
            cls.tmp.name, "complex_acl", conf, acl,
            listen_port=cls.listen_port, rdns_lookup=1,
        )
        cls.harness.start()

    @classmethod
    def tearDownClass(cls):
        cls.harness.stop()
        cls.backend.close()
        cls.dns.stop()
        cls.tmp.cleanup()

    def setUp(self):
        self.backend.reset_records()

    def _send(self, src_ip, helo, mfrom, rcpt, raw, mtls_ctx=None):
        cli = RawSMTPClient(self.listen_port, source_address=(src_ip, 0))
        try:
            self.assertEqual(cli.read_reply()[0], 220)
            self.assertEqual(cli.cmd(f"EHLO {helo}")[0], 250)
            if mtls_ctx is not None:
                cli.starttls(mtls_ctx)
                self.assertEqual(cli.cmd(f"EHLO {helo}")[0], 250)
            c, l = cli.cmd(f"MAIL FROM:<{mfrom}>")
            if c != 250:
                cli.cmd("QUIT")
                return c, l
            c, l = cli.cmd(f"RCPT TO:<{rcpt}>")
            if c != 250:
                cli.cmd("QUIT")
                return c, l
            self.assertEqual(cli.cmd("DATA")[0], 354)
            cli.send_raw(raw + ".\r\n")
            c, l = cli.read_reply()
            cli.cmd("QUIT")
            return c, l
        finally:
            cli.close()

    def test_01_open_relay_and_mtls_cross_tenant_enforcement(self):
        """Attacks #14 & #15: Unauth external relay denied; mTLS client bound strictly to Tenant A domains."""
        # 1. Unauthenticated external-to-external relay denied (0 backend conns)
        c, l = self._send(
            "127.0.0.10", "mail.good-rdns.test", "u@tenant-a.test", "victim@external.other",
            "From: u@tenant-a.test\r\nSubject: OpenRelay\r\n\r\nSpam\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("Relay access denied", l[0])
        self.assertEqual(self.backend.conn_count, 0)

        # 2. mTLS authenticated client relaying FORBIDDEN tenant-b.test -> cross-tenant denied!
        mtls_ctx = ssl.create_default_context(cafile=self.pki["ca_crt"])
        mtls_ctx.load_cert_chain(self.pki["cli_crt"], self.pki["cli_key"])
        c, l = self._send(
            "127.0.0.10", "mail.good-rdns.test", "spoof@tenant-b.test", "victim@external.other",
            "From: spoof@tenant-b.test\r\nSubject: CrossTenant\r\n\r\nSpoof\r\n",
            mtls_ctx=mtls_ctx,
        )
        self.assertEqual(c, 550)
        self.assertIn("Cross-tenant sender domain denied", l[0])
        self.assertEqual(self.backend.conn_count, 0)

        # 3. mTLS authenticated client relaying AUTHORIZED tenant-a.test -> accepted!
        c, l = self._send(
            "127.0.0.10", "mail.good-rdns.test", "app@tenant-a.test", "partner@external.other",
            "From: app@tenant-a.test\r\nSubject: Authorized\r\n\r\nLegit\r\n",
            mtls_ctx=mtls_ctx,
        )
        self.assertEqual(c, 250, f"Authorized mTLS relay failed: {c} {l}")
        hdrs = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-ACL-Path: outbound-tenant-a\r\n", hdrs)
        self.assertIn("X-ACL-Tier: CLEAN\r\n", hdrs)

    def test_02_multi_stage_weighted_scoring_subroutines_and_jump(self):
        """Multi-stage $risk scoring combines FCrDNS, DNSBL, SPF, DKIM, DMARC, subject regex, and Subject rewrite."""
        # 1. Clean sender (127.0.0.10, valid FCrDNS, SPF pass, neutral subject) -> risk = -1.0 -> CLEAN
        c, _ = self._send(
            "127.0.0.10", "mail.good-rdns.test", "u@spf-pass.test", "alice@corp.test",
            "From: u@spf-pass.test\r\nSubject: Regular Update\r\n\r\nHello\r\n",
        )
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-ACL-Path: inbound-hosted\r\n", h)
        self.assertIn("X-ACL-Tier: CLEAN\r\n", h)
        self.assertIn("Subject: Regular Update\r\n", h)

        # 2. Medium risk: FORGED PTR (+4.5) + no SPF (0) -> risk=4.5 >= 3.0 -> SUSPECT & Subject rewritten!
        c, _ = self._send(
            "127.0.0.11", "spoofed.forged-rdns.test", "u@spf-none.test", "alice@corp.test",
            "From: u@spf-none.test\r\nSubject: Invoice 42\r\n\r\nCheck\r\n",
        )
        self.assertEqual(c, 250)
        h = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-ACL-Tier: SUSPECT\r\n", h)
        self.assertIn("Subject: [SUSPECT] Invoice 42\r\n", h)

        # 3. High composite risk: FORGED PTR (+4.5) + "Urgent Wire" regex (+4.0) = 8.5 >= 8.0 -> REJECTED 550!
        self.backend.reset_records()
        c, l = self._send(
            "127.0.0.11", "spoofed.forged-rdns.test", "u@spf-none.test", "alice@corp.test",
            "From: u@spf-none.test\r\nSubject: URGENT WIRE transfer needed\r\n\r\nSend money\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("Composite risk score exceeded", l[0])
        self.assertEqual(len(self.backend.messages), 0)
        self.assertEqual(self.backend.connections[0]["data_count"], 0)

        # 4. Attack #16: External IP 127.0.0.15 impersonating corp.test -> SPF fail (+4) + DMARC reject (+9) -> 550!
        self.backend.reset_records()
        c, l = self._send(
            "127.0.0.15", "ext.unauth.test", "ceo@corp.test", "finance@corp.test",
            "From: ceo@corp.test\r\nSubject: Hello\r\n\r\nImpersonation\r\n",
        )
        self.assertEqual(c, 550)
        self.assertIn("Composite risk score exceeded", l[0])
        self.assertEqual(len(self.backend.messages), 0)

    def test_03_stateful_greylist_counter_and_hitlist_subscription_bombing(self):
        """Stateful greylist lifecycle, post-delivery counter progression, subscription bombing & harvest hitlists."""
        # A. Greylist lifecycle on fresh IP 127.0.0.15 (counter_relay is null/0 initially)
        self.backend.reset_records()
        c1, l1 = self._send(
            "127.0.0.15", "ext.unauth.test", "new@spf-none.test", "greylisted@corp.test",
            "From: new@spf-none.test\r\nSubject: GL1\r\n\r\nAttempt 1\r\n",
        )
        self.assertEqual(c1, 451, f"1st attempt should greylist: {c1} {l1}")
        self.assertIn("Greylisted new relay", l1[0])
        self.assertEqual(self.backend.conn_count, 0, "Greylisted RCPT must NOT hit backend")

        # Retry after delay (1s) -> passes greylist & delivers -> increments counter_relay to 1!
        time.sleep(1.2)
        c2, l2 = self._send(
            "127.0.0.15", "ext.unauth.test", "new@spf-none.test", "greylisted@corp.test",
            "From: new@spf-none.test\r\nSubject: GL2\r\n\r\nAttempt 2\r\n",
        )
        self.assertEqual(c2, 250, f"Retry after greylist delay failed: {c2} {l2}")
        h2 = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-ACL-Greylist-Delayed:", h2)

        # 3rd message from same IP with a BRAND-NEW sender bypasses greylisting immediately because counter_relay >= 1!
        c3, l3 = self._send(
            "127.0.0.15", "ext.unauth.test", "brandnew@spf-none.test", "greylisted@corp.test",
            "From: brandnew@spf-none.test\r\nSubject: GL3\r\n\r\nFast path\r\n",
        )
        self.assertEqual(c3, 250, f"Repeat relay should bypass greylist via counter_relay: {c3} {l3}")
        h3 = self.backend.messages[-1]["headers_raw"].decode()
        self.assertIn("X-ACL-RelayCount: 1\r\n", h3)

        # B. Attack #26 (Subscription bombing): 3 unrelated senders to victim-bomb@corp.test succeed, 4th gets 451!
        for i in range(1, 4):
            c, l = self._send(
                "127.0.0.10", "mail.good-rdns.test", f"newsletter{i}@spf-pass.test", "victim-bomb@corp.test",
                f"From: newsletter{i}@spf-pass.test\r\nSubject: Welcome {i}\r\n\r\nConfirm\r\n",
            )
            self.assertEqual(c, 250, f"Burst msg {i} failed: {c} {l}")

        self.backend.reset_records()
        c4, l4 = self._send(
            "127.0.0.10", "mail.good-rdns.test", "newsletter4@spf-pass.test", "victim-bomb@corp.test",
            "From: newsletter4@spf-pass.test\r\nSubject: Welcome 4\r\n\r\nBomb\r\n",
        )
        self.assertEqual(c4, 451)
        self.assertIn("subscription bombing", l4[0])
        self.assertEqual(self.backend.conn_count, 0, "Hitlist rate-limit must block BEFORE backend!")

        # C. Attacks #19 & #24 (Directory harvesting / verification amplification):
        # No-PTR IP 127.0.0.12 probes 5 recipients in one session -> 5th blocked 450 BEFORE reaching backend!
        self.backend.reset_records()
        self.backend.reject_rcpts["probe1@corp.test"] = (550, "5.1.1 Unknown")
        self.backend.reject_rcpts["probe2@corp.test"] = (550, "5.1.1 Unknown")
        self.backend.reject_rcpts["probe3@corp.test"] = (550, "5.1.1 Unknown")
        self.backend.reject_rcpts["probe4@corp.test"] = (550, "5.1.1 Unknown")
        cli = RawSMTPClient(self.listen_port, source_address=("127.0.0.12", 0))
        try:
            cli.read_reply()
            cli.cmd("EHLO harvester.test")
            self.assertEqual(cli.cmd("MAIL FROM:<probe@spf-none.test>")[0], 250)
            for i in range(1, 5):
                self.assertEqual(cli.cmd(f"RCPT TO:<probe{i}@corp.test>")[0], 550)
            # 5th probe triggers ip_rcpt_probes > 4 -> 450 BEFORE backend!
            c5, l5 = cli.cmd("RCPT TO:<probe5@corp.test>")
            self.assertEqual(c5, 450)
            self.assertIn("Recipient probe rate limit", l5[0])
            cli.cmd("QUIT")
        finally:
            cli.close()
        be_rcpts = [ln for v, ln in self.backend.connections[0]["commands"] if v == "RCPT"]
        self.assertEqual(len(be_rcpts), 4, "5th probe must NOT amplify to backend!")


# =============================================================================
# Suite 7: Per-Domain Backend Routing, Multi-Listeners, and Proxy Limits/Knobs
# =============================================================================

class TestProxyConfigAndRouting(unittest.TestCase):
    """
    Tests all newly added proxy configuration variables:
    - Per-domain backend_route["domain"] (exact, wildcard ".suffix", per-route TLS/SNI/helo/xforward,
      and 451 4.3.0 split-transaction deferral across differing backend routes)
    - Multiple listen_socket URIs, listen_backlog, custom smtp_banner, tls_required
    - smtp_max_recipients, smtp_max_messages, smtp_max_errors, smtp_max_headers,
      smtp_max_line_length, smtp_strict_envelope, smtp_require_helo,
      smtp_pipelining/smtp_smtputf8/smtp_8bitmime toggles, and smtp_session_timeout
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_cfg_")
        cls.pki = generate_pki(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_01_per_domain_backend_routing_wildcard_and_split_tx(self):
        """backend_route routes alpha.test & .beta.test to dedicated backends; mixed-route rcpts defer 451."""
        be_default = RecordingBackendMTA(allow_xforward=False)
        be_alpha = RecordingBackendMTA(allow_xforward=False)
        be_beta = RecordingBackendMTA(
            cert_path=self.pki["srv_crt"], key_path=self.pki["srv_key"],
            allow_starttls=True, allow_xforward=True,
        )
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "routes",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_default.port}@127.0.0.1"\n'
            f'backend_tls = "none"\n'
            f'backend_route["alpha.test"] = "inet:{be_alpha.port}@127.0.0.1"\n'
            f'backend_route[".beta.test"] = {{\n'
            f'    socket = "inet:{be_beta.port}@127.0.0.1",\n'
            f'    tls = "starttls",\n'
            f'    tls_ca = "{self.pki["ca_crt"]}",\n'
            f'    tls_sni = "localhost",\n'
            f'    tls_verify = 1,\n'
            f'    xforward = 1,\n'
            f'    helo_name = "beta-proxy.test"\n'
            f'}}\n',
            "eom accept\n", listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            # 1. Exact route alpha.test -> be_alpha only
            with smtplib.SMTP("127.0.0.1", p, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("s@example.com", ["u@alpha.test"], "Subject: Alpha\r\n\r\nA\r\n")
            self.assertEqual(len(be_alpha.messages), 1)
            self.assertEqual(len(be_beta.messages), 0)
            self.assertEqual(len(be_default.messages), 0)

            # 2. Wildcard route .beta.test matches BOTH sub.beta.test AND beta.test over STARTTLS + custom HELO
            with smtplib.SMTP("127.0.0.1", p, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("s@example.com", ["u@sub.beta.test", "v@beta.test"], "Subject: Beta\r\n\r\nB\r\n")
            self.assertEqual(len(be_beta.messages), 1)
            mb = be_beta.messages[0]
            self.assertEqual(mb["rcpts"], ["u@sub.beta.test", "v@beta.test"])
            self.assertTrue(mb["tls"])
            self.assertEqual(mb["sni"], "localhost")
            self.assertIn("ADDR=127.0.0.1", mb["xforward"])
            self.assertIn("beta-proxy.test", be_beta.connections[0]["ehlo_hosts"])

            # 3. Unmatched domain -> be_default
            with smtplib.SMTP("127.0.0.1", p, timeout=10) as s:
                s.ehlo("c.test")
                s.sendmail("s@example.com", ["u@other.example"], "Subject: Default\r\n\r\nD\r\n")
            self.assertEqual(len(be_default.messages), 1)

            # 4. Mixed-route transaction: alpha.test accepted 250, sub.beta.test deferred 451 4.3.0!
            be_alpha.reset_records()
            be_beta.reset_records()
            cli = RawSMTPClient(p)
            try:
                cli.read_reply()
                cli.cmd("EHLO mixed-route.test")
                self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<a@alpha.test>")[0], 250)
                c, l = cli.cmd("RCPT TO:<b@sub.beta.test>")
                self.assertEqual(c, 451, f"Expected 451 on cross-route RCPT, got {c} {l}")
                self.assertIn("4.3.0", l[0])
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("Subject: Split\r\n\r\nOnly alpha\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250)
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertEqual(len(be_alpha.messages), 1)
            self.assertEqual(be_alpha.messages[0]["rcpts"], ["a@alpha.test"])
            self.assertEqual(len(be_beta.messages), 0)
        finally:
            h.stop()
            be_default.close()
            be_alpha.close()
            be_beta.close()

    def test_02_multiple_listen_sockets_banner_and_tls_required(self):
        """Dual listen_socket list, custom smtp_banner, listen_backlog, and tls_required=1."""
        be = RecordingBackendMTA(allow_xforward=False)
        p1 = get_free_port()
        p2 = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "multi_listen",
            f'listen_socket = ( "inet:{p1}@127.0.0.1", "inet:{p2}@127.0.0.1" )\n'
            f'listen_backlog = 64\n'
            f'smtp_banner = "custom.banner.test ESMTP Ready"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'tls_cert = "{self.pki["srv_crt"]}"\n'
            f'tls_key = "{self.pki["srv_key"]}"\n'
            f'tls_required = 1\n',
            "eom accept\n", listen_port=p1,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            ctx = ssl.create_default_context(cafile=self.pki["ca_crt"])
            for port in (p1, p2):
                cli = RawSMTPClient(port)
                try:
                    c, l = cli.read_reply()
                    self.assertEqual(c, 220)
                    self.assertIn("custom.banner.test ESMTP Ready", l[0])
                    self.assertEqual(cli.cmd("EHLO c.test")[0], 250)
                    # Plaintext MAIL FROM rejected with 530 5.7.0 because tls_required=1
                    c, l = cli.cmd("MAIL FROM:<s@example.com>")
                    self.assertEqual(c, 530)
                    self.assertIn("5.7.0", l[0])
                    # Upgrade via STARTTLS -> succeeds!
                    cli.starttls(ctx)
                    self.assertEqual(cli.cmd("EHLO c.test")[0], 250)
                    self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                    self.assertEqual(cli.cmd("RCPT TO:<r@example.org>")[0], 250)
                    self.assertEqual(cli.cmd("DATA")[0], 354)
                    cli.send_raw(f"Subject: Port {port}\r\n\r\nOk\r\n.\r\n")
                    self.assertEqual(cli.read_reply()[0], 250)
                    cli.cmd("QUIT")
                finally:
                    cli.close()
            self.assertEqual(len(be.messages), 2)
        finally:
            h.stop()
            be.close()

    def test_03_session_limits_strict_envelope_and_extension_toggles(self):
        """Enforce max_recipients, max_messages, max_errors, max_headers, max_line_length, strict_envelope, EHLO toggles."""
        be = RecordingBackendMTA(allow_xforward=False)
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "limits",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'smtp_max_recipients = 2\n'
            f'smtp_max_messages = 2\n'
            f'smtp_max_errors = 3\n'
            f'smtp_max_headers = 4\n'
            f'smtp_max_line_length = 256\n'
            f'smtp_strict_envelope = 1\n'
            f'smtp_require_helo = 1\n'
            f'smtp_pipelining = 0\n'
            f'smtp_smtputf8 = 0\n'
            f'smtp_8bitmime = 0\n'
            f'smtp_session_timeout = 3\n',
            "eom accept\n", listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            # 1. EHLO omits disabled extensions; strict_envelope rejects bare addr; max_recipients=2 defers 3rd with 452
            cli = RawSMTPClient(p)
            try:
                cli.read_reply()
                c, lines = cli.cmd("EHLO lim.test")
                self.assertEqual(c, 250)
                ehlo_str = "\n".join(lines).upper()
                for disabled in ("PIPELINING", "SMTPUTF8", "8BITMIME"):
                    self.assertNotIn(disabled, ehlo_str)

                self.assertEqual(cli.cmd("MAIL FROM: bare@example.com")[0], 501)
                self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<r1@example.org>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<r2@example.org>")[0], 250)
                c3, l3 = cli.cmd("RCPT TO:<r3@example.org>")
                self.assertEqual(c3, 452)
                self.assertIn("4.5.3", l3[0])

                # Message #1 succeeds
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("Subject: M1\r\n\r\nOk\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250)

                # Message #2 succeeds
                self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<r1@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("Subject: M2\r\n\r\nOk\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250)

                # Message #3 exceeds smtp_max_messages=2 -> 421 + close
                cm3, lm3 = cli.cmd("MAIL FROM:<s@example.com>")
                self.assertEqual(cm3, 421)
                self.assertIn("Too many messages", lm3[0])
            finally:
                cli.close()

            # 2. smtp_max_headers=4 rejects 5-header message with 552
            cli = RawSMTPClient(p)
            try:
                cli.read_reply()
                cli.cmd("EHLO hdrs.test")
                cli.cmd("MAIL FROM:<s@example.com>")
                cli.cmd("RCPT TO:<r1@example.org>")
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("H1: 1\r\nH2: 2\r\nH3: 3\r\nH4: 4\r\nH5: 5\r\n\r\nBody\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 552)
            finally:
                cli.close()

            # 3. smtp_max_line_length=256 rejects 300-byte command line with 500
            #    and smtp_max_errors=3 closes with 421 on 3rd error
            cli = RawSMTPClient(p)
            try:
                cli.read_reply()
                self.assertEqual(cli.cmd("EHLO " + ("a" * 300))[0], 500)  # err 1
                self.assertEqual(cli.cmd("BOGUS1")[0], 502)               # err 2
                self.assertEqual(cli.cmd("BOGUS2")[0], 502)               # err 3 -> followed by 421
                c421, l421 = cli.read_reply()
                self.assertEqual(c421, 421)
                self.assertIn("Too many errors", l421[0])
            finally:
                cli.close()
        finally:
            h.stop()
            be.close()


class MockRspamdServer:
    """In-process HTTP/1.1 /checkv2 mock Rspamd server for E2E testing."""

    def __init__(self, handler_fn=None, required_password=None):
        self.stop_evt = threading.Event()
        self.lock = threading.Lock()
        self.requests = []
        self.handler_fn = handler_fn
        self.required_password = required_password

        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(32)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    def _handle(self, conn):
        try:
            conn.settimeout(5.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            hdr_raw, rest = buf.split(b"\r\n\r\n", 1)
            lines = hdr_raw.decode("utf-8", errors="replace").split("\r\n")
            req_line = lines[0]
            headers = {}
            rcpts = []
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    kl = k.strip().lower()
                    vl = v.strip()
                    if kl == "rcpt":
                        rcpts.append(vl)
                    else:
                        headers[kl] = vl
            clen = int(headers.get("content-length", "0"))
            body = rest
            while len(body) < clen:
                chunk = conn.recv(min(8192, clen - len(body)))
                if not chunk:
                    break
                body += chunk
            body = body[:clen]

            rec = {
                "request_line": req_line,
                "headers": headers,
                "rcpts": rcpts,
                "body": body.decode("utf-8", errors="replace"),
            }
            with self.lock:
                self.requests.append(rec)

            if self.required_password is not None:
                if headers.get("password") != self.required_password:
                    conn.sendall(
                        b"HTTP/1.1 403 Forbidden\r\n"
                        b"Content-Length: 12\r\n"
                        b"Connection: close\r\n\r\n"
                        b"Unauthorized"
                    )
                    return

            status = 200
            chunked = False
            payload = {
                "score": 0.0,
                "required_score": 15.0,
                "action": "no action",
                "symbols": {},
            }
            if self.handler_fn is not None:
                res = self.handler_fn(rec)
                if isinstance(res, tuple):
                    status, payload, chunked = res
                else:
                    payload = res

            raw_json = json.dumps(payload).encode("utf-8")
            if status != 200:
                resp = (
                    f"HTTP/1.1 {status} Error\r\n"
                    f"Content-Length: {len(raw_json)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("utf-8") + raw_json
            elif chunked:
                # Split across two HTTP/1.1 chunks to verify dechunking
                mid = max(1, len(raw_json) // 2)
                c1, c2 = raw_json[:mid], raw_json[mid:]
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n"
                    + f"{len(c1):x}\r\n".encode("ascii") + c1 + b"\r\n"
                    + f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n"
                    + b"0\r\n\r\n"
                )
            else:
                resp = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(raw_json)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("utf-8") + raw_json
            conn.sendall(resp)
        finally:
            conn.close()

    def close(self):
        self.stop_evt.set()
        self.srv.close()
        self.thread.join(timeout=3)


class TestTLSReload(unittest.TestCase):
    """Zero-downtime TLS certificate reload via SIGHUP and mopherctl reload."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_reload_")

    def tearDown(self):
        self.tmp.cleanup()

    def _gen_ca_and_cert(self, ca_crt, ca_key, prefix, cn):
        key = os.path.join(self.tmp.name, f"{prefix}.key")
        csr = os.path.join(self.tmp.name, f"{prefix}.csr")
        crt = os.path.join(self.tmp.name, f"{prefix}.crt")
        ext = os.path.join(self.tmp.name, f"{prefix}.ext")
        with open(ext, "w") as f:
            f.write("subjectAltName=DNS:localhost,IP:127.0.0.1\n"
                    "extendedKeyUsage=serverAuth\n")
        run_cmd([
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", csr, "-subj", f"/CN={cn}",
        ])
        run_cmd([
            "openssl", "x509", "-req", "-in", csr,
            "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
            "-out", crt, "-days", "1", "-extfile", ext,
        ])
        return crt, key

    def _fetch_peer_cn(self, port, ca_crt):
        ctx = ssl.create_default_context(cafile=ca_crt)
        cli = RawSMTPClient(port, timeout=(30.0 if ENABLE_VALGRIND else 10.0))
        try:
            self.assertEqual(cli.read_reply()[0], 220)
            self.assertEqual(cli.cmd("EHLO probe.test")[0], 250)
            cli.starttls(ctx)
            cert = cli.sock.getpeercert()
            cli.cmd("QUIT")
            for rdn in cert.get("subject", ()):
                for k, v in rdn:
                    if k == "commonName":
                        return v
            return None
        finally:
            cli.close()

    def test_01_sighup_and_mopherctl_reload_zero_downtime(self):
        """SIGHUP and mopherctl reload swap TLS certs without breaking in-flight TLS sessions; bad certs keep old ctx."""
        ca_key = os.path.join(self.tmp.name, "ca.key")
        ca_crt = os.path.join(self.tmp.name, "ca.crt")
        run_cmd([
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", ca_key, "-out", ca_crt,
            "-days", "1", "-nodes", "-subj", "/CN=Reload Test CA",
        ])

        cert_a, key_a = self._gen_ca_and_cert(ca_crt, ca_key, "a", "cert-a.mopher.test")
        cert_b, key_b = self._gen_ca_and_cert(ca_crt, ca_key, "b", "cert-b.mopher.test")
        cert_c, key_c = self._gen_ca_and_cert(ca_crt, ca_key, "c", "cert-c.mopher.test")

        live_crt = os.path.join(self.tmp.name, "live.crt")
        live_key = os.path.join(self.tmp.name, "live.key")
        shutil.copyfile(cert_a, live_crt)
        shutil.copyfile(key_a, live_key)

        be = RecordingBackendMTA(allow_xforward=False)
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "tls_reload",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'tls_cert = "{live_crt}"\n'
            f'tls_key = "{live_key}"\n',
            "eom accept\n", listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            # 1. Start an in-flight STARTTLS session on Cert A and hold it open
            ctx = ssl.create_default_context(cafile=ca_crt)
            inflight = RawSMTPClient(p)
            try:
                self.assertEqual(inflight.read_reply()[0], 220)
                self.assertEqual(inflight.cmd("EHLO inflight.test")[0], 250)
                inflight.starttls(ctx)
                inflight_cn = dict(x[0] for x in inflight.sock.getpeercert()["subject"])["commonName"]
                self.assertEqual(inflight_cn, "cert-a.mopher.test")
                self.assertEqual(inflight.cmd("EHLO inflight.test")[0], 250)
                self.assertEqual(inflight.cmd("MAIL FROM:<s@example.com>")[0], 250)

                # 2. Replace live cert/key with Cert B and send SIGHUP
                shutil.copyfile(cert_b, live_crt)
                shutil.copyfile(key_b, live_key)
                h.proc.send_signal(signal.SIGHUP)

                # Poll until new connection presents Cert B
                deadline = time.time() + (20.0 if ENABLE_VALGRIND else 5.0)
                got_cn = None
                while time.time() < deadline:
                    got_cn = self._fetch_peer_cn(p, ca_crt)
                    if got_cn == "cert-b.mopher.test":
                        break
                    time.sleep(0.05)
                self.assertEqual(got_cn, "cert-b.mopher.test")

                # 3. Complete the in-flight Cert-A session seamlessly!
                self.assertEqual(inflight.cmd("RCPT TO:<r@example.org>")[0], 250)
                self.assertEqual(inflight.cmd("DATA")[0], 354)
                inflight.send_raw("Subject: In-flight across SIGHUP\r\n\r\nSurvived reload!\r\n.\r\n")
                self.assertEqual(inflight.read_reply()[0], 250)
                inflight.cmd("QUIT")
            finally:
                inflight.close()

            self.assertEqual(len(be.messages), 1)
            self.assertIn("Survived reload!", be.messages[0]["raw"].decode("utf-8"))

            # 4. Replace live cert/key with Cert C and reload via mopherctl reload
            shutil.copyfile(cert_c, live_crt)
            shutil.copyfile(key_c, live_key)
            res = run_cmd([MOPHERCTL, "-s", f"unix:{h.ctrl_sock}", "reload"])
            self.assertEqual(res.returncode, 0)
            self.assertEqual(self._fetch_peer_cn(p, ca_crt), "cert-c.mopher.test")

            # 5. Write a corrupt cert/key mismatch -> mopherctl reload fails AND Cert C stays active!
            shutil.copyfile(cert_a, live_crt)  # mismatched with key_c!
            bad_res = run_cmd([MOPHERCTL, "-s", f"unix:{h.ctrl_sock}", "reload"], check=False)
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertEqual(self._fetch_peer_cn(p, ca_crt), "cert-c.mopher.test")
        finally:
            h.stop()
            be.close()


class TestMultiDomainDualDKIM(unittest.TestCase):
    """Per-domain & dual-algorithm (RSA-SHA256 + Ed25519-SHA256) DKIM signing + DMARC alignment."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_dkim_multi_")
        self.dns = None

    def tearDown(self):
        if self.dns is not None:
            self.dns.stop()
        self.tmp.cleanup()

    def _gen_rsa_key(self, name):
        priv = os.path.join(self.tmp.name, f"{name}.rsa.key")
        pub = os.path.join(self.tmp.name, f"{name}.rsa.pub")
        run_cmd(["openssl", "genrsa", "-out", priv, "2048"])
        run_cmd(["openssl", "rsa", "-in", priv, "-pubout", "-out", pub])
        return priv, _pem_pubkey_to_b64(pub)

    def _gen_ed25519_key(self, name):
        priv = os.path.join(self.tmp.name, f"{name}.ed25519.key")
        pub = os.path.join(self.tmp.name, f"{name}.ed25519.pub")
        run_cmd(["openssl", "genpkey", "-algorithm", "ED25519", "-out", priv])
        run_cmd(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub])
        # Extract raw 32-byte Ed25519 public key (RFC 8463 p= format: last 32 bytes of SPKI DER)
        der = base64.b64decode(_pem_pubkey_to_b64(pub))
        raw_b64 = base64.b64encode(der[-32:]).decode("ascii")
        return priv, raw_b64

    def test_01_per_domain_dual_rsa_ed25519_signing_and_verification(self):
        """Dual RSA+Ed25519 signing for alpha.test, single key for beta.test, wildcard .wild.test, and reload."""
        alpha_rsa_key, alpha_rsa_pub = self._gen_rsa_key("alpha")
        alpha_ed_key, alpha_ed_pub = self._gen_ed25519_key("alpha")
        beta_rsa_key, beta_rsa_pub = self._gen_rsa_key("beta")
        beta_rsa_key2, beta_rsa_pub2 = self._gen_rsa_key("beta2")
        wild_rsa_key, wild_rsa_pub = self._gen_rsa_key("wild")

        live_beta_key = os.path.join(self.tmp.name, "live_beta.key")
        shutil.copyfile(beta_rsa_key, live_beta_key)

        dns_lines = [
            _format_dnsmasq_txt("rsa1._domainkey.alpha.test", f"v=DKIM1; k=rsa; p={alpha_rsa_pub}"),
            _format_dnsmasq_txt("ed1._domainkey.alpha.test", f"v=DKIM1; k=ed25519; p={alpha_ed_pub}"),
            _format_dnsmasq_txt("_dmarc.alpha.test", "v=DMARC1; p=reject; adkim=s; aspf=r"),
            _format_dnsmasq_txt("b1._domainkey.beta.test", f"v=DKIM1; k=rsa; p={beta_rsa_pub}"),
            _format_dnsmasq_txt("_dmarc.beta.test", "v=DMARC1; p=reject; adkim=s"),
            _format_dnsmasq_txt("w1._domainkey.wild.test", f"v=DKIM1; k=rsa; p={wild_rsa_pub}"),
            _format_dnsmasq_txt("_dmarc.wild.test", "v=DMARC1; p=reject; adkim=r"),
        ]
        self.dns = DnsmasqHarness(self.tmp.name, dns_lines)
        self.dns.start()

        # 1. Outbound signing proxy
        be_out = RecordingBackendMTA(allow_xforward=False)
        p_out = get_free_port()
        h_out = MopherProxyHarness(
            self.tmp.name, "dkim_sign",
            f'listen_socket = "inet:{p_out}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_out.port}@127.0.0.1"\n'
            f'add_received_header = 0\n'
            f'mopher_header = 0\n'
            f'dkim_sign_domain["alpha.test"] = (\n'
            f'    {{ selector = "rsa1", algorithm = "rsa-sha256", key = "{alpha_rsa_key}" }},\n'
            f'    {{ selector = "ed1",  algorithm = "ed25519-sha256", key = "{alpha_ed_key}" }}\n'
            f')\n'
            f'dkim_sign_domain["beta.test"] = {{\n'
            f'    selector = "b1", algorithm = "rsa-sha256", key = "{live_beta_key}"\n'
            f'}}\n'
            f'dkim_sign_domain[".wild.test"] = {{\n'
            f'    selector = "w1", algorithm = "rsa-sha256", key = "{wild_rsa_key}"\n'
            f'}}\n',
            "eom accept\n", listen_port=p_out,
        )
        # 2. Inbound verifying proxy (verifies both RSA & Ed25519 + DMARC alignment via dnsmasq!)
        be_in = RecordingBackendMTA(allow_xforward=False)
        p_in = get_free_port()
        h_in = MopherProxyHarness(
            self.tmp.name, "dkim_verify",
            f'listen_socket = "inet:{p_in}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_in.port}@127.0.0.1"\n'
            f'add_received_header = 0\n'
            f'mopher_header = 0\n',
            'eom add header "X-DKIM" value dkim\n'
            'eom add header "X-DKIM-Count" value ((dkim_count == 2) ? "2" : ((dkim_count == 1) ? "1" : "0"))\n'
            'eom add header "X-DKIM-Valid" value ((dkim_valid == 2) ? "2" : ((dkim_valid == 1) ? "1" : "0"))\n'
            'eom add header "X-DMARC" value dmarc\n'
            'eom accept\n',
            listen_port=p_in,
        )

        h_out.start()
        h_in.start()
        try:
            def send_raw_msg(port, sender, rcpt, raw_msg):
                cli = RawSMTPClient(port)
                try:
                    self.assertEqual(cli.read_reply()[0], 220)
                    self.assertEqual(cli.cmd("EHLO mta.test")[0], 250)
                    self.assertEqual(cli.cmd(f"MAIL FROM:<{sender}>")[0], 250)
                    self.assertEqual(cli.cmd(f"RCPT TO:<{rcpt}>")[0], 250)
                    self.assertEqual(cli.cmd("DATA")[0], 354)
                    cli.send_raw(raw_msg + "\r\n.\r\n")
                    self.assertEqual(cli.read_reply()[0], 250)
                    cli.cmd("QUIT")
                finally:
                    cli.close()

            # A. alpha.test -> dual RSA-SHA256 + Ed25519-SHA256 signatures
            send_raw_msg(
                p_out, "alice@alpha.test", "bob@dest.test",
                "From: Alice <alice@alpha.test>\r\n"
                "To: Bob <bob@dest.test>\r\n"
                "Subject: Dual Algo Test\r\n"
                "Date: Wed, 16 Dec 2026 22:00:00 +0000\r\n"
                "Message-ID: <dual1@alpha.test>\r\n\r\n"
                "Hello dual RSA + Ed25519!"
            )
            signed_alpha = be_out.messages[-1]["raw"].decode("utf-8")
            sigs = [ln for ln in signed_alpha.split("\r\n") if ln.lower().startswith("dkim-signature:")]
            self.assertEqual(len(sigs), 2, f"Expected 2 DKIM-Signature headers, got:\n{signed_alpha}")
            self.assertIn("a=rsa-sha256", signed_alpha)
            self.assertIn("s=rsa1", signed_alpha)
            self.assertIn("a=ed25519-sha256", signed_alpha)
            self.assertIn("s=ed1", signed_alpha)
            self.assertIn("d=alpha.test", signed_alpha)

            # Verify signed_alpha on inbound proxy -> BOTH signatures pass + DMARC passes!
            send_raw_msg(p_in, "alice@alpha.test", "bob@dest.test", signed_alpha.rstrip("\r\n"))
            verified_alpha = be_in.messages[-1]["raw"].decode("utf-8")
            self.assertIn("X-DKIM: pass\r\n", verified_alpha)
            self.assertIn("X-DKIM-Count: 2\r\n", verified_alpha)
            self.assertIn("X-DKIM-Valid: 2\r\n", verified_alpha)
            self.assertIn("X-DMARC: pass\r\n", verified_alpha)

            # B. beta.test -> signed with beta.test key ONLY
            send_raw_msg(
                p_out, "bob@beta.test", "dest@dest.test",
                "From: bob@beta.test\r\nSubject: Beta\r\nMessage-ID: <b1@beta.test>\r\n\r\nBeta body"
            )
            signed_beta = be_out.messages[-1]["raw"].decode("utf-8")
            self.assertIn("d=beta.test", signed_beta)
            self.assertIn("s=b1", signed_beta)
            self.assertNotIn("d=alpha.test", signed_beta)
            send_raw_msg(p_in, "bob@beta.test", "dest@dest.test", signed_beta.rstrip("\r\n"))
            verified_beta = be_in.messages[-1]["raw"].decode("utf-8")
            self.assertIn("X-DKIM: pass\r\n", verified_beta)
            self.assertIn("X-DMARC: pass\r\n", verified_beta)

            # C. sub.wild.test -> wildcard .wild.test signs with d=wild.test, relaxed DMARC passes!
            send_raw_msg(
                p_out, "news@sub.wild.test", "dest@dest.test",
                "From: news@sub.wild.test\r\nSubject: Wild\r\nMessage-ID: <w1@sub.wild.test>\r\n\r\nWild body"
            )
            signed_wild = be_out.messages[-1]["raw"].decode("utf-8")
            self.assertIn("d=wild.test", signed_wild)
            self.assertIn("s=w1", signed_wild)
            send_raw_msg(p_in, "news@sub.wild.test", "dest@dest.test", signed_wild.rstrip("\r\n"))
            verified_wild = be_in.messages[-1]["raw"].decode("utf-8")
            self.assertIn("X-DKIM: pass\r\n", verified_wild)
            self.assertIn("X-DMARC: pass\r\n", verified_wild)

            # D. Unconfigured domain -> NOT signed (no misaligned DKIM-Signature added)
            send_raw_msg(
                p_out, "other@unknown.test", "dest@dest.test",
                "From: other@unknown.test\r\nSubject: None\r\n\r\nNo sig"
            )
            unsigned_msg = be_out.messages[-1]["raw"].decode("utf-8")
            self.assertNotIn("DKIM-Signature:", unsigned_msg)

            # E. Hot-reload DKIM key for beta.test via mopherctl reload -> old DNS pubkey now fails!
            shutil.copyfile(beta_rsa_key2, live_beta_key)
            res = run_cmd([MOPHERCTL, "-s", f"unix:{h_out.ctrl_sock}", "reload"])
            self.assertEqual(res.returncode, 0)
            send_raw_msg(
                p_out, "bob@beta.test", "dest@dest.test",
                "From: bob@beta.test\r\nSubject: Rotated\r\nMessage-ID: <b2@beta.test>\r\n\r\nRotated key"
            )
            signed_beta_rotated = be_out.messages[-1]["raw"].decode("utf-8")
            self.assertIn("d=beta.test", signed_beta_rotated)
            send_raw_msg(p_in, "bob@beta.test", "dest@dest.test", signed_beta_rotated.rstrip("\r\n"))
            verified_rotated = be_in.messages[-1]["raw"].decode("utf-8")
            # Since DNS still holds beta_rsa_pub (key #1), signature made with key #2 must fail verification,
            # proving the reloaded private key was actually activated!
            self.assertIn("X-DKIM: fail\r\n", verified_rotated)
        finally:
            h_in.stop()
            h_out.stop()
            be_in.close()
            be_out.close()

    def test_02_sender_mta_ip_and_fcrdns_ptr_limits(self):
        """DKIM signing restricts sender MTAs by IP/CIDR or FCrDNS-validated PTR and refuses forged PTRs."""
        k_ip, pub_ip = self._gen_rsa_key("iponly")
        k_ptr, pub_ptr = self._gen_rsa_key("ptronly")
        k_inh, pub_inh = self._gen_rsa_key("inherited")
        k_ovr, pub_ovr = self._gen_rsa_key("override")

        dns_lines = [
            # Authorized FCrDNS peers
            "host-record=mta1.good-mta.test,127.0.0.10",
            "host-record=relay2.pool.good-mta.test,127.0.0.14",
            # Forged PTR: 127.0.0.11 claims mta1.good-mta.test, whose A is 127.0.0.10 != 127.0.0.11!
            "ptr-record=11.0.0.127.in-addr.arpa,mta1.good-mta.test",
            # 127.0.0.12 intentionally has NO PTR record (NXDOMAIN)
            # Valid FCrDNS but outside allowlist
            "host-record=ext.attacker.test,127.0.0.15",
            # PTR SERVFAIL (TEMPFAIL)
            "server=/16.0.0.127.in-addr.arpa/127.0.0.1#{SERVFAIL_PORT}",

            # DKIM public keys for end-to-end cryptographic verification
            _format_dnsmasq_txt("s1._domainkey.iponly.test", f"v=DKIM1; k=rsa; p={pub_ip}"),
            _format_dnsmasq_txt("s1._domainkey.ptronly.test", f"v=DKIM1; k=rsa; p={pub_ptr}"),
            _format_dnsmasq_txt("s1._domainkey.inherited.test", f"v=DKIM1; k=rsa; p={pub_inh}"),
            _format_dnsmasq_txt("s1._domainkey.override.test", f"v=DKIM1; k=rsa; p={pub_ovr}"),
        ]
        self.dns = DnsmasqHarness(self.tmp.name, dns_lines)
        self.dns.start()

        be_out = RecordingBackendMTA(allow_xforward=False)
        p_out = get_free_port()
        h_out = MopherProxyHarness(
            self.tmp.name, "dkim_sender_acl",
            f'listen_socket = "inet:{p_out}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_out.port}@127.0.0.1"\n'
            f'add_received_header = 0\n'
            f'mopher_header = 0\n'
            f'dkim_sign_ips = "127.0.0.20"\n'
            f'dkim_sign_ptrs = "mta1.good-mta.test"\n'
            f'dkim_sign_domain["iponly.test"] = {{\n'
            f'    selector = "s1", algorithm = "rsa-sha256", key = "{k_ip}",\n'
            f'    sign_ips = ( "127.0.0.20/31" )\n'
            f'}}\n'
            f'dkim_sign_domain["ptronly.test"] = {{\n'
            f'    selector = "s1", algorithm = "rsa-sha256", key = "{k_ptr}",\n'
            f'    sign_ptrs = ( "mta1.good-mta.test", ".pool.good-mta.test" )\n'
            f'}}\n'
            f'dkim_sign_domain["inherited.test"] = {{\n'
            f'    selector = "s1", algorithm = "rsa-sha256", key = "{k_inh}"\n'
            f'}}\n'
            f'dkim_sign_domain["override.test"] = {{\n'
            f'    selector = "s1", algorithm = "rsa-sha256", key = "{k_ovr}",\n'
            f'    sign_ips = 127.0.0.21\n'
            f'}}\n',
            "eom accept\n", listen_port=p_out, rdns_lookup=0,
        )

        be_in = RecordingBackendMTA(allow_xforward=False)
        p_in = get_free_port()
        h_in = MopherProxyHarness(
            self.tmp.name, "dkim_sender_acl_verify",
            f'listen_socket = "inet:{p_in}@127.0.0.1"\n'
            f'backend_socket = "inet:{be_in.port}@127.0.0.1"\n'
            f'add_received_header = 0\n'
            f'mopher_header = 0\n',
            'eom add header "X-DKIM" value dkim\n'
            'eom accept\n',
            listen_port=p_in, rdns_lookup=0,
        )

        h_out.start()
        h_in.start()
        try:
            def send_from(src_ip, port, sender, raw_msg):
                cli = RawSMTPClient(port, source_address=(src_ip, 0))
                try:
                    self.assertEqual(cli.read_reply()[0], 220)
                    self.assertEqual(cli.cmd("EHLO mta.test")[0], 250)
                    self.assertEqual(cli.cmd(f"MAIL FROM:<{sender}>")[0], 250)
                    self.assertEqual(cli.cmd("RCPT TO:<dest@dest.test>")[0], 250)
                    self.assertEqual(cli.cmd("DATA")[0], 354)
                    cli.send_raw(raw_msg + "\r\n.\r\n")
                    self.assertEqual(cli.read_reply()[0], 250)
                    cli.cmd("QUIT")
                finally:
                    cli.close()

            def mk_msg(domain, tag):
                return (
                    f"From: user@{domain}\r\n"
                    f"To: dest@dest.test\r\n"
                    f"Subject: {tag}\r\n"
                    f"Message-ID: <{tag}@{domain}>\r\n\r\n"
                    f"Body for {tag}"
                )

            # 1. IP/CIDR restriction (127.0.0.20/31 -> allows .20 and .21 only)
            for allowed_ip in ("127.0.0.20", "127.0.0.21"):
                send_from(allowed_ip, p_out, "u@iponly.test", mk_msg("iponly.test", f"ok-{allowed_ip}"))
                raw = be_out.messages[-1]["raw"].decode("utf-8")
                self.assertIn("DKIM-Signature:", raw, f"Expected signing for {allowed_ip}")
                self.assertIn("d=iponly.test", raw)
                send_from("127.0.0.1", p_in, "u@iponly.test", raw.rstrip("\r\n"))
                self.assertIn("X-DKIM: pass\r\n", be_in.messages[-1]["raw"].decode("utf-8"))

            for denied_ip in ("127.0.0.10", "127.0.0.15", "127.0.0.22"):
                send_from(denied_ip, p_out, "u@iponly.test", mk_msg("iponly.test", f"deny-{denied_ip}"))
                raw = be_out.messages[-1]["raw"].decode("utf-8")
                self.assertNotIn("DKIM-Signature:", raw, f"Must NOT sign for unauthorized IP {denied_ip}")

            # 2. PTR + FCrDNS restriction (works even with rdns_lookup=0!)
            # 2a. Valid exact FCrDNS (127.0.0.10 -> mta1.good-mta.test -> 127.0.0.10) -> SIGNED
            send_from("127.0.0.10", p_out, "u@ptronly.test", mk_msg("ptronly.test", "exact-ptr"))
            raw = be_out.messages[-1]["raw"].decode("utf-8")
            self.assertIn("DKIM-Signature:", raw)
            self.assertIn("d=ptronly.test", raw)
            send_from("127.0.0.1", p_in, "u@ptronly.test", raw.rstrip("\r\n"))
            self.assertIn("X-DKIM: pass\r\n", be_in.messages[-1]["raw"].decode("utf-8"))

            # 2b. Valid wildcard suffix FCrDNS (127.0.0.14 -> relay2.pool.good-mta.test -> 127.0.0.14) -> SIGNED
            send_from("127.0.0.14", p_out, "u@ptronly.test", mk_msg("ptronly.test", "wild-ptr"))
            raw = be_out.messages[-1]["raw"].decode("utf-8")
            self.assertIn("DKIM-Signature:", raw)
            self.assertIn("d=ptronly.test", raw)

            # 2c. FORGED PTR (127.0.0.11 -> mta1.good-mta.test -> A 127.0.0.10 != 127.0.0.11) -> MUST NOT SIGN!
            send_from("127.0.0.11", p_out, "u@ptronly.test", mk_msg("ptronly.test", "forged-ptr"))
            raw = be_out.messages[-1]["raw"].decode("utf-8")
            self.assertNotIn("DKIM-Signature:", raw, "MUST NOT sign forged PTR sender!")

            # 2d. Missing PTR (127.0.0.12), non-allowlisted PTR (127.0.0.15), SERVFAIL PTR (127.0.0.16),
            #     and global IP 127.0.0.20 (must NOT leak into ptronly.test!) -> MUST NOT SIGN!
            for denied_ip, label in (
                ("127.0.0.12", "no-ptr"),
                ("127.0.0.15", "unallowed-ptr"),
                ("127.0.0.16", "servfail-ptr"),
                ("127.0.0.20", "global-ip-no-leak"),
            ):
                send_from(denied_ip, p_out, "u@ptronly.test", mk_msg("ptronly.test", label))
                raw = be_out.messages[-1]["raw"].decode("utf-8")
                self.assertNotIn("DKIM-Signature:", raw, f"Must NOT sign ptronly.test for {label} ({denied_ip})")

            # 3. Inherited global ACL (dkim_sign_ips="127.0.0.20" OR dkim_sign_ptrs="mta1.good-mta.test")
            for allowed_ip, label in (("127.0.0.20", "inh-ip"), ("127.0.0.10", "inh-ptr")):
                send_from(allowed_ip, p_out, "u@inherited.test", mk_msg("inherited.test", label))
                raw = be_out.messages[-1]["raw"].decode("utf-8")
                self.assertIn("DKIM-Signature:", raw, f"Expected inherited signing for {label}")
            for denied_ip, label in (("127.0.0.11", "inh-forged"), ("127.0.0.21", "inh-other-ip"), ("127.0.0.14", "inh-other-ptr")):
                send_from(denied_ip, p_out, "u@inherited.test", mk_msg("inherited.test", label))
                raw = be_out.messages[-1]["raw"].decode("utf-8")
                self.assertNotIn("DKIM-Signature:", raw, f"Must NOT sign inherited.test for {label}")

            # 4. Per-domain override (sign_ips = 127.0.0.21 overrides BOTH global dkim_sign_ips & dkim_sign_ptrs)
            send_from("127.0.0.21", p_out, "u@override.test", mk_msg("override.test", "ovr-ok"))
            self.assertIn("DKIM-Signature:", be_out.messages[-1]["raw"].decode("utf-8"))
            for denied_ip, label in (("127.0.0.20", "ovr-global-ip"), ("127.0.0.10", "ovr-global-ptr")):
                send_from(denied_ip, p_out, "u@override.test", mk_msg("override.test", label))
                self.assertNotIn("DKIM-Signature:", be_out.messages[-1]["raw"].decode("utf-8"),
                                 f"Global sender ACL must NOT leak into overridden profile ({label})")
        finally:
            h_in.stop()
            h_out.stop()
            be_in.close()
            be_out.close()

    def test_03_invalid_sender_mta_config_rejected(self):
        """Malformed dkim_sign_ips or dkim_sign_ptrs causes mopherd to fail config initialization."""
        k_bad, _ = self._gen_rsa_key("badcfg")
        be = RecordingBackendMTA(allow_xforward=False)
        try:
            for name, bad_line in (
                ("bad_cidr", 'dkim_sign_ips = "10.0.0.0/99"\n'),
                ("bad_ptr_wildcard", 'dkim_sign_ptrs = "*.example.org"\n'),
                ("bad_ptr_dot", 'dkim_sign_ptrs = "."\n'),
            ):
                p = get_free_port()
                conf_path = os.path.join(self.tmp.name, f"{name}.conf")
                acl_path = os.path.join(self.tmp.name, f"{name}.acl")
                ctrl_sock = os.path.join(self.tmp.name, f"{name}.ctl")
                with open(acl_path, "w") as f:
                    f.write("eom accept\n")
                with open(conf_path, "w") as f:
                    f.write(
                        f'acl_path = "{acl_path}"\n'
                        f'control_socket = "unix:{ctrl_sock}"\n'
                        f'listen_socket = "inet:{p}@127.0.0.1"\n'
                        f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
                        f'{bad_line}'
                        f'dkim_sign = 1\n'
                        f'dkim_domain = "bad.test"\n'
                        f'dkim_selector = "s1"\n'
                        f'dkim_key = "{k_bad}"\n'
                    )
                res = run_cmd([MOPHERD, "-f", "-c", conf_path], check=False)
                self.assertNotEqual(res.returncode, 0, f"Expected startup failure for {name}")
        finally:
            be.close()


class TestNativeRspamd(unittest.TestCase):
    """End-to-end tests for the native Rspamd (/checkv2) module."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_rspamd_")

    def tearDown(self):
        self.tmp.cleanup()

    def test_01_rspamd_ham_greylist_spam_chunked_and_error(self):
        """Native rspamd.so sends full metadata + raw message, parses JSON & chunked replies, exposes ACL symbols."""
        def rspamd_handler(rec):
            body = rec["body"]
            if "X-Test-Case: spam" in body:
                return (
                    200,
                    {
                        "score": 18.25,
                        "required_score": 15.0,
                        "action": "reject",
                        "subject": "***SPAM*** Buy now",
                        "symbols": {
                            "GTUBE": {"name": "GTUBE", "score": 1000.0},
                            "BAYES_SPAM": {"name": "BAYES_SPAM", "score": 5.1},
                        },
                    },
                    True,  # Test Transfer-Encoding: chunked decoding too!
                )
            if "X-Test-Case: greylist" in body:
                return (
                    200,
                    {
                        "score": 4.5,
                        "required_score": 15.0,
                        "action": "greylist",
                        "symbols": {"GREYLIST_CHECK": {"score": 0.0}},
                    },
                    False,
                )
            if "X-Test-Case: error" in body:
                return (500, {"error": "internal"}, False)
            return (
                200,
                {
                    "score": -1.25,
                    "required_score": 15.0,
                    "action": "no action",
                    "symbols": {"DKIM_SIGNED": {"score": -0.1}, "HAM_RULE": {"score": -1.15}},
                },
                False,
            )

        rspamd = MockRspamdServer(handler_fn=rspamd_handler, required_password="s3cr3t-password")
        be = RecordingBackendMTA(allow_xforward=False)
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "rspamd",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'rspamd_socket = "inet:{rspamd.port}@127.0.0.1"\n'
            f'rspamd_password = "s3cr3t-password"\n'
            f'rspamd_timeout = 5\n',
            'eom rspamd_action == RSPAMD_REJECT && "GTUBE" in rspamd_symbols && rspamd_spam == 1 '
            'reject reply "550" xcode "5.7.1" message "Rejected by Rspamd"\n'
            'eom rspamd_action == RSPAMD_GREYLIST '
            'tempfail reply "451" xcode "4.7.1" message "Greylisted by Rspamd"\n'
            'eom add header "X-Rspamd-Action" value rspamd_action\n'
            'eom "HAM_RULE" in rspamd_symbols && rspamd_spam == 0 && rspamd_score < 0.0 '
            'add header "X-Rspamd-Ham" value "yes"\n'
            'eom accept\n',
            listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            def send_case(tc_hdr, rcpts=("rcpt1@example.org",)):
                cli = RawSMTPClient(p)
                try:
                    self.assertEqual(cli.read_reply()[0], 220)
                    self.assertEqual(cli.cmd("EHLO sender.rspamd.test")[0], 250)
                    self.assertEqual(cli.cmd("MAIL FROM:<sender@example.com>")[0], 250)
                    for r in rcpts:
                        self.assertEqual(cli.cmd(f"RCPT TO:<{r}>")[0], 250)
                    self.assertEqual(cli.cmd("DATA")[0], 354)
                    cli.send_raw(
                        f"From: sender@example.com\r\n"
                        f"Subject: Rspamd Test\r\n"
                        f"X-Test-Case: {tc_hdr}\r\n\r\n"
                        f"Body for {tc_hdr}\r\n.\r\n"
                    )
                    code, lines = cli.read_reply()
                    cli.cmd("QUIT")
                    return code, lines
                finally:
                    cli.close()

            # 1. Ham -> accepted with X-Rspamd-Action & X-Rspamd-Ham headers, full metadata sent to Rspamd
            c, _ = send_case("ham", rcpts=("u1@example.org", "u2@example.org"))
            self.assertEqual(c, 250)
            self.assertEqual(len(be.messages), 1)
            msg0 = be.messages[0]["raw"].decode("utf-8")
            self.assertIn("X-Rspamd-Action: no action\r\n", msg0)
            self.assertIn("X-Rspamd-Ham: yes\r\n", msg0)
            self.assertIn("rspamd_score=-1.25", msg0)

            req0 = rspamd.requests[0]
            self.assertEqual(req0["request_line"], "POST /checkv2 HTTP/1.1")
            self.assertEqual(req0["headers"].get("ip"), "127.0.0.1")
            self.assertEqual(req0["headers"].get("helo"), "sender.rspamd.test")
            self.assertEqual(req0["headers"].get("from"), "sender@example.com")
            self.assertEqual(req0["headers"].get("password"), "s3cr3t-password")
            self.assertEqual(req0["rcpts"], ["u1@example.org", "u2@example.org"])
            self.assertIn("Body for ham", req0["body"])

            # 2. Greylist -> 451 4.7.1, never delivered to backend
            c, lines = send_case("greylist")
            self.assertEqual(c, 451)
            self.assertIn("Greylisted by Rspamd", lines[0])
            self.assertEqual(len(be.messages), 1)

            # 3. Spam (chunked JSON response!) -> 550 5.7.1, never delivered to backend
            c, lines = send_case("spam")
            self.assertEqual(c, 550)
            self.assertIn("Rejected by Rspamd", lines[0])
            self.assertEqual(len(be.messages), 1)

            # 4. Rspamd 500 error -> graceful 451 tempfail (ACL error), no crash, not delivered
            c, _ = send_case("error")
            self.assertEqual(c, 451)
            self.assertEqual(len(be.messages), 1)
        finally:
            h.stop()
            be.close()
            rspamd.close()


class TestConfigAndACLSuffixes(unittest.TestCase):
    """Verify integer suffixes (s, m, h, d, B, K, M, G) in mopherd.conf and mopherd.acl."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_suffix_")

    def tearDown(self):
        self.tmp.cleanup()

    def test_01_conf_and_acl_integer_suffixes(self):
        """mopherd -C and live proxy accept 50M, 200K, 12h, 1d, 2G, 512B, etc. and reject bad/overflow suffixes."""
        be = RecordingBackendMTA(allow_xforward=False)
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "suffix_ok",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'message_max_size = 50M\n'
            f'message_memory_limit = 512K\n'
            f'header_max_size = 1M\n'
            f'smtp_max_line_length = 8192B\n'
            f'smtp_timeout = 60s\n'
            f'smtp_session_timeout = 10m\n'
            f'greylist_deadline = 1d\n'
            f'greylist_visa = 30d\n'
            f'counter_expire_low = 12h\n'
            f'add_received_header = 0\n'
            f'mopher_header = 0\n',
            'eom 50M == 52428800 && 200K == 204800 && 2G == 2147483648 && '
            '512B == 512 && 10s == 10 && 5m == 300 && 12h == 43200 && 1d == 86400 '
            'add header "X-Suffix-OK" value "yes"\n'
            'eom accept\n',
            listen_port=p, rdns_lookup=0,
        )

        # 1. mopherd -C syntax check passes with all documented suffixes
        chk = run_cmd([MOPHERD, "-C", "-c", h.conf_path], check=False)
        self.assertEqual(chk.returncode, 0, f"mopherd -C failed:\n{chk.stdout}\n{chk.stderr}")

        # 2. Live proxy advertises SIZE 52428800 (50M) and evaluates ACL suffixes accurately
        h.start()
        try:
            cli = RawSMTPClient(p)
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                code, lines = cli.cmd("EHLO suffix.test")
                self.assertEqual(code, 250)
                ehlo_text = "\n".join(lines)
                self.assertIn("SIZE 52428800", ehlo_text, f"Expected SIZE 52428800 in EHLO:\n{ehlo_text}")
                self.assertEqual(cli.cmd("MAIL FROM:<a@suffix.test>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<b@dest.test>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("From: a@suffix.test\r\nSubject: Suffix\r\n\r\nHello\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250)
                cli.cmd("QUIT")
            finally:
                cli.close()
            raw = be.messages[-1]["raw"].decode("utf-8")
            self.assertIn("X-Suffix-OK: yes\r\n", raw)

            # 3. Negative checks: invalid suffix and integer overflow rejected by mopherd -C
            for name, bad_line in (
                ("bad_suffix_X", "message_max_size = 50X\n"),
                ("bad_suffix_MB", "message_max_size = 50MB\n"),
                ("bad_overflow", "message_max_size = 9999999999999G\n"),
            ):
                bad_conf = os.path.join(self.tmp.name, f"{name}.conf")
                with open(bad_conf, "w") as f:
                    f.write(
                        f'acl_path = "{h.acl_path}"\n'
                        f'control_socket = "unix:{self.tmp.name}/{name}.ctl"\n'
                        f'{bad_line}'
                    )
                res = run_cmd([MOPHERD, "-C", "-c", bad_conf], check=False)
                self.assertNotEqual(res.returncode, 0, f"Expected mopherd -C failure for {name}")
        finally:
            h.stop()
            be.close()

    def test_02_default_acl_syntax_and_clamav_fail_closed(self):
        """Default /etc/mopher/mopherd.acl passes mopherd -C, and unreachable clamd fails closed with is null / allowlist ACLs."""
        # 1. Default installed config & ACL must pass mopherd -C
        if os.path.exists("/etc/mopher/mopherd.conf") and os.path.exists("/etc/mopher/mopherd.acl"):
            chk = run_cmd([MOPHERD, "-C", "-c", "/etc/mopher/mopherd.conf"], check=False)
            self.assertEqual(chk.returncode, 0, f"Default mopherd.conf/acl failed -C:\n{chk.stdout}\n{chk.stderr}")

        # 2. Unreachable clamd socket: both fail-closed patterns must return 451 and never deliver to backend
        dead_sock = os.path.join(self.tmp.name, "missing_clamd.ctl")
        for tag, acl in (
            (
                "clamav_is_null",
                'eom clamav_clean is null tempfail reply "451" xcode "4.3.0" message "Virus scanner unavailable"\n'
                'eom clamav_clean == 0 reject reply "550" xcode "5.7.1" message "Malware detected"\n'
                'eom accept\n',
            ),
            (
                "clamav_allowlist",
                'eom clamav_clean == 0 reject reply "550" xcode "5.7.1" message "Malware detected"\n'
                'eom clamav_clean == 1 continue\n'
                'eom tempfail reply "451" xcode "4.3.0" message "Virus scanner unavailable"\n',
            ),
        ):
            be = RecordingBackendMTA(allow_xforward=False)
            p = get_free_port()
            h = MopherProxyHarness(
                self.tmp.name, tag,
                f'listen_socket = "inet:{p}@127.0.0.1"\n'
                f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
                f'clamav_socket = "unix:{dead_sock}"\n'
                f'connect_retries = 0\n',
                acl,
                listen_port=p, rdns_lookup=0,
            )
            h.start()
            try:
                cli = RawSMTPClient(p)
                try:
                    self.assertEqual(cli.read_reply()[0], 220)
                    self.assertEqual(cli.cmd("EHLO clamd-down.test")[0], 250)
                    self.assertEqual(cli.cmd("MAIL FROM:<a@test.example>")[0], 250)
                    self.assertEqual(cli.cmd("RCPT TO:<b@dest.example>")[0], 250)
                    self.assertEqual(cli.cmd("DATA")[0], 354)
                    cli.send_raw("From: a@test.example\r\nSubject: Scan\r\n\r\nPayload\r\n.\r\n")
                    code, lines = cli.read_reply()
                    self.assertEqual(code, 451, f"{tag}: expected 451 fail-closed, got {code} {lines}")
                    self.assertIn("Virus scanner unavailable", lines[0])
                    cli.cmd("QUIT")
                finally:
                    cli.close()
                self.assertEqual(len(be.messages), 0, f"{tag}: unscanned message must not reach backend")
            finally:
                h.stop()
                be.close()


class MockClamdServer:
    """Minimal ClamAV clamd zINSTREAM mock server on loopback TCP."""

    def __init__(self, virus_marker=b"EICAR-TEST-VIRUS",
                 virus_name="Eicar-Test-Signature"):
        self.virus_marker = virus_marker
        self.virus_name = virus_name
        self.stop_evt = threading.Event()
        self.lock = threading.Lock()
        self.scanned = []
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(32)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    @staticmethod
    def _recv_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _handle(self, conn):
        conn.settimeout(5.0)
        try:
            cmd = self._recv_exact(conn, 10)
            if cmd != b"zINSTREAM\x00":
                conn.sendall(b"UNKNOWN COMMAND\x00")
                return
            payload = bytearray()
            while True:
                hdr = self._recv_exact(conn, 4)
                if hdr is None:
                    return
                (chunk_len,) = struct.unpack("!I", hdr)
                if chunk_len == 0:
                    break
                data = self._recv_exact(conn, chunk_len)
                if data is None:
                    return
                payload.extend(data)
            raw = bytes(payload)
            with self.lock:
                self.scanned.append(raw)
            if self.virus_marker in raw:
                conn.sendall(f"stream: {self.virus_name} FOUND\x00".encode("ascii"))
            else:
                conn.sendall(b"stream: OK\x00")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop(self):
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
        try:
            self.srv.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class TestACLTestFileSuite(unittest.TestCase):
    """
    End-to-end execution of the repository's config/mopherd.acl.test self-test ACL
    (and config/mopherd.conf.test syntax verification).

    Drives every expression assertion, stage hook, control-flow construct, action,
    and module feature defined in config/mopherd.acl.test against a live mopherd
    proxy with local DNS, TLS, Rspamd, and ClamAV mocks, then asserts zero ERROR
    lines were logged by the ACL self-checks.
    """

    REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ACL_TEST_PATH = os.path.join(REPO_ROOT, "config", "mopherd.acl.test")
    CONF_TEST_PATH = os.path.join(REPO_ROOT, "config", "mopherd.conf.test")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_acltest_")

    def tearDown(self):
        self.tmp.cleanup()

    def test_01_syntax_check_acl_and_conf_test_files(self):
        """Both config/mopherd.acl.test and config/mopherd.conf.test pass mopherd -C."""
        self.assertTrue(os.path.isfile(self.ACL_TEST_PATH), f"Missing {self.ACL_TEST_PATH}")
        self.assertTrue(os.path.isfile(self.CONF_TEST_PATH), f"Missing {self.CONF_TEST_PATH}")

        # 1. Check config/mopherd.acl.test with minimal config
        min_conf = os.path.join(self.tmp.name, "acl_only.conf")
        with open(min_conf, "w") as f:
            f.write(
                f'mopherd_user = "root"\n'
                f'mopherd_group = "root"\n'
                f'acl_path = "{self.ACL_TEST_PATH}"\n'
                f'control_socket = "unix:{self.tmp.name}/acl_only.ctl"\n'
                f'spool_dir = "{self.tmp.name}"\n'
            )
        res = run_cmd([MOPHERD, "-C", "-c", min_conf], check=False)
        self.assertEqual(res.returncode, 0, f"mopherd -C on mopherd.acl.test failed:\n{res.stdout}\n{res.stderr}")

        # 2. Check config/mopherd.conf.test (rewriting /tmp/*.bdb into tmpdir)
        with open(self.CONF_TEST_PATH, "r") as f:
            conf_test_body = f.read()
        conf_test_body = conf_test_body.replace('"/tmp/', f'"{self.tmp.name}/')
        full_conf = os.path.join(self.tmp.name, "conf_test.conf")
        with open(full_conf, "w") as f:
            f.write(
                f'mopherd_user = "root"\n'
                f'mopherd_group = "root"\n'
                f'acl_path = "{self.ACL_TEST_PATH}"\n'
                f'control_socket = "unix:{self.tmp.name}/conf_test.ctl"\n'
                f'spool_dir = "{self.tmp.name}"\n'
                + conf_test_body
            )
        res = run_cmd([MOPHERD, "-C", "-c", full_conf], check=False)
        self.assertEqual(res.returncode, 0, f"mopherd -C on mopherd.conf.test failed:\n{res.stdout}\n{res.stderr}")

    def test_02_full_acl_test_file_e2e(self):
        """Run config/mopherd.acl.test live across all stages, modules, actions, and self-checks."""
        pki = generate_pki(self.tmp.name)
        keys, dns_lines = _build_standard_dns_zone(self.tmp.name)
        dns = DnsmasqHarness(self.tmp.name, dns_lines)
        dns.start()

        def rspamd_handler(rec):
            if "X-ACL-Rspamd-Case: spam" in rec["body"]:
                return (
                    200,
                    {
                        "score": 20.0,
                        "required_score": 15.0,
                        "action": "reject",
                        "symbols": {"GTUBE": {"score": 1000.0}},
                    },
                    False,
                )
            return (
                200,
                {
                    "score": -0.5,
                    "required_score": 15.0,
                    "action": "no action",
                    "symbols": {"HAM": {"score": -0.5}},
                },
                False,
            )

        rspamd = MockRspamdServer(handler_fn=rspamd_handler)
        clamd = MockClamdServer()
        be = RecordingBackendMTA(allow_xforward=True)
        listen_port = get_free_port()

        conf = (
            f'listen_socket = "inet:{listen_port}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'backend_xforward = 1\n'
            f'tls_cert = "{pki["srv_crt"]}"\n'
            f'tls_key = "{pki["srv_key"]}"\n'
            f'tls_ca = "{pki["ca_crt"]}"\n'
            f'authserv_id = "proxy.mopher.test"\n'
            f'rspamd_socket = "inet:{rspamd.port}@127.0.0.1"\n'
            f'rspamd_timeout = 5\n'
            f'clamav_socket = "inet:{clamd.port}@127.0.0.1"\n'
            f'connect_retries = 0\n'
            f'tarpit_progress_interval = 1\n'
            f'add_received_header = 0\n'
            f'mopher_header = 0\n'
        )
        h = MopherProxyHarness(
            self.tmp.name, "acltest", conf,
            acl_path=self.ACL_TEST_PATH,
            listen_port=listen_port,
            rdns_lookup=1,
            log_level=7,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)

        def send_msg(mail_from, rcpt_to, raw_data, helo="client.acl.test",
                     use_starttls=False, source_address=None):
            cli = RawSMTPClient(listen_port, source_address=source_address)
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                self.assertEqual(cli.cmd(f"EHLO {helo}")[0], 250)
                if use_starttls:
                    ctx = ssl.create_default_context(cafile=pki["ca_crt"])
                    cli.starttls(ctx)
                    self.assertEqual(cli.cmd(f"EHLO {helo}")[0], 250)
                code, lines = cli.cmd(f"MAIL FROM:<{mail_from}>")
                if code != 250:
                    cli.cmd("QUIT")
                    return "mail_from", code, lines
                code, lines = cli.cmd(f"RCPT TO:<{rcpt_to}>")
                if code != 250:
                    cli.cmd("QUIT")
                    return "rcpt_to", code, lines
                code, lines = cli.cmd("DATA")
                if code != 354:
                    cli.cmd("QUIT")
                    return "data", code, lines
                cli.send_raw(raw_data)
                if not raw_data.endswith(b"\r\n.\r\n"):
                    cli.send_raw(b"\r\n.\r\n")
                code, lines = cli.read_reply()
                cli.cmd("QUIT")
                return "eom", code, lines
            finally:
                cli.close()

        try:
            # 1. Baseline plaintext message (runs all init..eom + close self-checks)
            stage, code, lines = send_msg(
                "alice@acl.test", "bob@acl.test",
                b"From: alice@acl.test\r\nTo: bob@acl.test\r\nSubject: Baseline\r\n\r\nHello world.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250), f"Baseline failed: {stage} {code} {lines}")
            self.assertIn(b"X-ACL-Test-Suite: pass\r\n", be.messages[-1]["raw"])
            self.assertNotIn(b"X-ACL-TLS:", be.messages[-1]["raw"])

            # 2. STARTTLS message (verifies tls_active, protocol == "ESMTPS", tls_version, tls_cipher)
            stage, code, lines = send_msg(
                "alice@acl.test", "bob@acl.test",
                b"From: alice@acl.test\r\nSubject: TLS\r\n\r\nEncrypted body.\r\n.\r\n",
                use_starttls=True,
            )
            self.assertEqual((stage, code), ("eom", 250), f"STARTTLS failed: {stage} {code} {lines}")
            tls_raw = be.messages[-1]["raw"].decode("utf-8")
            self.assertIn("X-ACL-Test-Suite: pass\r\n", tls_raw)
            self.assertRegex(tls_raw, r"X-ACL-TLS: TLSv1\.\d/ESMTPS\r\n")

            # 3. UNKNOWN command + ABORT (RSET after MAIL FROM) + CLOSE stage checks
            cli = RawSMTPClient(listen_port)
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                self.assertEqual(cli.cmd("EHLO probe.acl.test")[0], 250)
                self.assertEqual(cli.cmd("FOOBAR arg1")[0], 502)
                self.assertEqual(cli.cmd("MAIL FROM:<abort@acl.test>")[0], 250)
                self.assertEqual(cli.cmd("RSET")[0], 250)
                cli.cmd("QUIT")
            finally:
                cli.close()

            # 4. HELO reject, MAIL FROM reject/tempfail, early accept, RCPT reject
            cli = RawSMTPClient(listen_port)
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                code, lines = cli.cmd("EHLO reject-helo.acl.test")
                self.assertEqual(code, 550)
                self.assertIn("ACL test HELO reject", lines[0])
                cli.cmd("QUIT")
            finally:
                cli.close()

            stage, code, lines = send_msg(
                "reject-from@acl.test", "bob@acl.test", b"Subject: x\r\n\r\nhi\r\n.\r\n"
            )
            self.assertEqual((stage, code), ("mail_from", 550))
            self.assertIn("ACL test MAIL FROM reject", lines[0])

            stage, code, lines = send_msg(
                "tempfail-from@acl.test", "bob@acl.test", b"Subject: x\r\n\r\nhi\r\n.\r\n"
            )
            self.assertEqual((stage, code), ("mail_from", 451))
            self.assertIn("ACL test MAIL FROM tempfail", lines[0])

            # Early accept in envfrom short-circuits subsequent ACL stages (so X-ACL-Test-Suite is NOT added)
            before_early = len(be.messages)
            stage, code, lines = send_msg(
                "accept-early@acl.test", "bob@acl.test",
                b"From: accept-early@acl.test\r\nSubject: Early\r\n\r\nBypassed EOM.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250))
            self.assertEqual(len(be.messages), before_early + 1)
            self.assertNotIn(b"X-ACL-Test-Suite: pass", be.messages[-1]["raw"])

            stage, code, lines = send_msg(
                "alice@acl.test", "reject-rcpt@acl.test", b"Subject: x\r\n\r\nhi\r\n.\r\n"
            )
            self.assertEqual((stage, code), ("rcpt_to", 550))
            self.assertIn("ACL test RCPT reject", lines[0])

            # 5. Discard at EOM (250 to client, NOT delivered to backend)
            before_discard = len(be.messages)
            stage, code, lines = send_msg(
                "alice@acl.test", "discard@acl.test",
                b"From: alice@acl.test\r\nSubject: Discard\r\n\r\nDrop me.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250))
            self.assertEqual(len(be.messages), before_discard)

            # 6. Tarpit (1s delay + tarpit_delayed >= 1)
            t0 = time.monotonic()
            stage, code, lines = send_msg(
                "alice@acl.test", "tarpit@acl.test",
                b"From: alice@acl.test\r\nSubject: Tarpit\r\n\r\nSlow.\r\n.\r\n",
            )
            elapsed = time.monotonic() - t0
            self.assertEqual((stage, code), ("eom", 250))
            self.assertGreaterEqual(elapsed, 0.9)
            tarpit_raw = be.messages[-1]["raw"].decode("utf-8")
            self.assertIn("X-ACL-Tarpit: 1\r\n", tarpit_raw)
            self.assertIn("X-ACL-Test-Suite: pass\r\n", tarpit_raw)

            # 7. Greylist (delay 1s attempts 1 -> 1st 451, sleep 1.2s, 2nd passes with greylist_delayed >= 1)
            stage, code, lines = send_msg(
                "grey-sender@acl.test", "greylist@acl.test",
                b"From: grey-sender@acl.test\r\nSubject: Grey1\r\n\r\nAttempt 1.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("rcpt_to", 451))
            self.assertIn("ACL test greylisted", lines[0])
            time.sleep(1.2)
            stage, code, lines = send_msg(
                "grey-sender@acl.test", "greylist@acl.test",
                b"From: grey-sender@acl.test\r\nSubject: Grey2\r\n\r\nAttempt 2.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250), f"Greylist retry failed: {stage} {code} {lines}")
            grey_raw = be.messages[-1]["raw"].decode("utf-8")
            m = re.search(r"X-ACL-Greylist: (\d+)\r\n", grey_raw)
            self.assertIsNotNone(m, f"Missing X-ACL-Greylist:\n{grey_raw}")
            self.assertGreaterEqual(int(m.group(1)), 1)

            # 8. Message modification (insert/change/delete header, change from, add/delete rcpt, change body)
            stage, code, lines = send_msg(
                "orig@acl.test", "msgmod@acl.test",
                b"From: orig@acl.test\r\n"
                b"X-ACL-Edit: original\r\n"
                b"X-ACL-Delete: remove-me\r\n"
                b"Subject: MsgMod\r\n\r\n"
                b"Original body.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250))
            mod_msg = be.messages[-1]
            self.assertEqual(mod_msg["from"], "rewritten@acl.test")
            self.assertEqual(mod_msg["rcpts"], ["added@acl.test"])
            mod_raw = mod_msg["raw"].decode("utf-8")
            self.assertTrue(mod_raw.startswith("X-ACL-Inserted: top\r\n"), f"Inserted header not at top:\n{mod_raw}")
            self.assertIn("X-ACL-Edit: modified\r\n", mod_raw)
            self.assertNotIn("X-ACL-Delete:", mod_raw)
            self.assertIn("X-ACL-Test-Suite: pass\r\n", mod_raw)
            self.assertEqual(mod_msg["body_raw"], b"ACL test replaced body.\r\n")

            # 9. Email authentication (SPF + DKIM + DMARC + ARC + Authentication-Results)
            auth_hdrs = [
                ("From", "alice@dmarc-reject.test"),
                ("To", "auth-check@acl.test"),
                ("Subject", "Auth Check"),
            ]
            auth_body = b"Authenticated message body.\r\n"
            dkim_sig = _dkim_sign_simple_simple(
                self.tmp.name, keys["dmarc_priv"], auth_hdrs, auth_body,
                domain="dmarc-reject.test", selector="dk1",
            )
            auth_raw_in = (
                f"{dkim_sig}\r\n"
                f"From: alice@dmarc-reject.test\r\n"
                f"To: auth-check@acl.test\r\n"
                f"Subject: Auth Check\r\n\r\n"
            ).encode("ascii") + auth_body + b".\r\n"
            stage, code, lines = send_msg(
                "alice@dmarc-reject.test", "auth-check@acl.test",
                auth_raw_in,
                helo="mail.good-rdns.test",
                source_address=("127.0.0.10", 0),
            )
            self.assertEqual((stage, code), ("eom", 250), f"Auth check failed: {stage} {code} {lines}")
            auth_out = be.messages[-1]["raw"].decode("utf-8")
            self.assertIn("X-ACL-SPF: pass\r\n", auth_out)
            self.assertIn("X-ACL-DKIM: pass\r\n", auth_out)
            self.assertIn("X-ACL-DMARC: pass\r\n", auth_out)
            self.assertIn("X-ACL-ARC: none\r\n", auth_out)
            self.assertIn("X-ACL-AuthRes:", auth_out)
            self.assertIn("spf=pass", auth_out)
            self.assertIn("dkim=pass", auth_out)
            self.assertIn("dmarc=pass", auth_out)

            # 10. Rspamd (ham accepted with header, spam rejected with 550)
            stage, code, lines = send_msg(
                "alice@acl.test", "rspamd-check@acl.test",
                b"From: alice@acl.test\r\nSubject: Ham\r\nX-ACL-Rspamd-Case: ham\r\n\r\nClean text.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250))
            self.assertIn("X-ACL-Rspamd: no action:0\r\n", be.messages[-1]["raw"].decode("utf-8"))

            before_spam = len(be.messages)
            stage, code, lines = send_msg(
                "alice@acl.test", "rspamd-check@acl.test",
                b"From: alice@acl.test\r\nSubject: Spam\r\nX-ACL-Rspamd-Case: spam\r\n\r\nBuy now!\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 550))
            self.assertIn("ACL test Rspamd reject", lines[0])
            self.assertEqual(len(be.messages), before_spam)

            # 11. ClamAV (clean -> pass + header, virus -> 550 reject, clamd down -> 451 fail-closed)
            stage, code, lines = send_msg(
                "alice@acl.test", "clamav-check@acl.test",
                b"From: alice@acl.test\r\nSubject: Clean\r\n\r\nSafe document.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250))
            self.assertIn("X-ACL-ClamAV: clean\r\n", be.messages[-1]["raw"].decode("utf-8"))

            before_virus = len(be.messages)
            stage, code, lines = send_msg(
                "alice@acl.test", "clamav-check@acl.test",
                b"From: alice@acl.test\r\nSubject: Virus\r\n\r\nEICAR-TEST-VIRUS payload.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 550))
            self.assertIn("ACL test ClamAV virus: Eicar-Test-Signature", lines[0])
            self.assertEqual(len(be.messages), before_virus)

            clamd.close()
            stage, code, lines = send_msg(
                "alice@acl.test", "clamav-check@acl.test",
                b"From: alice@acl.test\r\nSubject: Down\r\n\r\nScanner stopped.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 451))
            self.assertIn("ACL test ClamAV unavailable", lines[0])
            self.assertEqual(len(be.messages), before_virus)

            # 12. Post-delivery counters (counter_relay & counter_penpal increment after delivery)
            stage, code, lines = send_msg(
                "penpal-sender@acl.test", "counter-check@acl.test",
                b"From: penpal-sender@acl.test\r\nSubject: C1\r\n\r\nFirst.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250))
            c1_raw = be.messages[-1]["raw"].decode("utf-8")
            m_r1 = re.search(r"X-ACL-Counter-Relay: (\d+)\r\n", c1_raw)
            m_p1 = re.search(r"X-ACL-Counter-Penpal: (\d+)\r\n", c1_raw)
            self.assertIsNotNone(m_r1)
            self.assertIsNotNone(m_p1)
            r1, p1 = int(m_r1.group(1)), int(m_p1.group(1))

            stage, code, lines = send_msg(
                "penpal-sender@acl.test", "counter-check@acl.test",
                b"From: penpal-sender@acl.test\r\nSubject: C2\r\n\r\nSecond.\r\n.\r\n",
            )
            self.assertEqual((stage, code), ("eom", 250))
            c2_raw = be.messages[-1]["raw"].decode("utf-8")
            m_r2 = re.search(r"X-ACL-Counter-Relay: (\d+)\r\n", c2_raw)
            m_p2 = re.search(r"X-ACL-Counter-Penpal: (\d+)\r\n", c2_raw)
            self.assertIsNotNone(m_r2)
            self.assertIsNotNone(m_p2)
            r2, p2 = int(m_r2.group(1)), int(m_p2.group(1))
            self.assertEqual(r2, r1 + 1, f"counter_relay did not increment: {r1} -> {r2}")
            self.assertEqual(p2, p1 + 1, f"counter_penpal did not increment: {p1} -> {p2}")
        finally:
            h.stop()
            be.close()
            clamd.close()
            rspamd.close()
            dns.stop()

        # Verify mopherd captured ACL logs and ZERO self-test ERROR lines were emitted!
        log_output = h.last_stderr + "\n" + h.last_stdout
        self.assertIn(
            "acl.test init checks completed",
            log_output,
            f"Expected ACL debug sentinel in mopherd logs:\n{log_output}",
        )
        error_lines = [
            line for line in log_output.splitlines()
            if re.search(r"\bERROR\b", line)
        ]
        self.assertEqual(
            error_lines, [],
            "config/mopherd.acl.test logged ERROR(s):\n" + "\n".join(error_lines),
        )


# =============================================================================
# Suite 12: Security Hardening, Overflows, Control Socket & Hostile Scanners
# =============================================================================


class TestSecurityHardeningAndOverflows(unittest.TestCase):
    """Targeted security, overflow, protocol abuse, and fail-closed tests."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mopher_sec_")
        self.pki = generate_pki(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_01_oversized_line_command_injection_and_unbounded_drain(self):
        """Oversized SMTP command tail must be drained (no command splitting) and capped."""
        be = RecordingBackendMTA()
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "line_split",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'smtp_max_line_length = 256\n'
            f'smtp_max_errors = 10\n',
            "eom accept\n",
            listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            # 1. Oversized line with an injected MAIL FROM in the tail (>256B)
            cli = RawSMTPClient(p)
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                cli.send_raw(b"EHLO " + (b"A" * 300) + b"MAIL FROM:<injected@evil.test>\r\n")
                c, lines = cli.read_reply()
                self.assertEqual(c, 500, f"Expected 500 for oversized line, got {c} {lines}")

                # If tail was NOT drained, MAIL FROM would have been executed and RCPT would succeed!
                c2, lines2 = cli.cmd("RCPT TO:<victim@example.org>")
                self.assertEqual(
                    c2, 503,
                    f"Injected MAIL FROM tail executed! Expected 503, got {c2} {lines2}",
                )

                # Same session must recover cleanly for a normal transaction
                self.assertEqual(cli.cmd("EHLO ok.test")[0], 250)
                self.assertEqual(cli.cmd("MAIL FROM:<legit@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<bob@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("Subject: AfterOversize\r\n\r\nOK\r\n.\r\n")
                self.assertEqual(cli.read_reply()[0], 250)
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertEqual(len(be.messages), 1)
            self.assertEqual(be.messages[0]["from"], "legit@example.com")

            # 2. Unbounded >64KiB line with NO newline must hit drain cap and drop connection cleanly
            s = socket.create_connection(("127.0.0.1", p), timeout=10)
            try:
                s.settimeout(10)
                banner = s.recv(4096)
                self.assertTrue(banner.startswith(b"220 "))
                try:
                    s.sendall(b"EHLO " + (b"Z" * 70000))
                except (BrokenPipeError, ConnectionResetError):
                    pass
                # Server must close without hanging
                try:
                    rem = s.recv(4096)
                    self.assertEqual(rem, b"")
                except ConnectionResetError:
                    pass
            finally:
                s.close()

            # Follow-up normal delivery confirms daemon stayed healthy
            with smtplib.SMTP("127.0.0.1", p, timeout=15) as smtp:
                smtp.ehlo("after-cap.test")
                smtp.sendmail("ok@example.com", ["bob@example.org"], "Subject: OK\r\n\r\nStill alive.\r\n")
            self.assertEqual(len(be.messages), 2)
        finally:
            h.stop()
            be.close()

    def test_02_esmtp_size_integer_overflow_and_acl_arithmetic_overflow(self):
        """Malformed/overflowing ESMTP SIZE= and ACL signed integer overflows fail safely."""
        be = RecordingBackendMTA()
        p = get_free_port()
        acl = (
            'envrcpt envrcpt_addr == "overflow-add@example.org" && (9223372036854775807 + 1) < 0 reject reply "550" message "Wrapped"\n'
            'envrcpt envrcpt_addr == "overflow-add@example.org" && (9223372036854775807 + 1) >= 0 reject reply "550" message "Evaluated"\n'
            'envrcpt envrcpt_addr == "overflow-sub@example.org" && ((0 - 9223372036854775807 - 1) - 1) > 0 reject reply "550" message "Wrapped"\n'
            'envrcpt envrcpt_addr == "overflow-mul@example.org" && (9223372036854775807 * 2) != 0 reject reply "550" message "Wrapped"\n'
            'envrcpt envrcpt_addr == "overflow-div@example.org" && ((0 - 9223372036854775807 - 1) / -1) != 0 reject reply "550" message "Wrapped"\n'
            'eom accept\n'
        )
        h = MopherProxyHarness(
            self.tmp.name, "int_overflow",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'smtp_max_errors = 20\n',
            acl,
            listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            bad_sizes = [
                "SIZE=9223372036854775808",
                "SIZE=99999999999999999999999999999",
                "SIZE=-1",
                "SIZE=+100",
                "SIZE=0x100",
                "SIZE=123abc",
                "SIZE=",
            ]
            cli = RawSMTPClient(p)
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                self.assertEqual(cli.cmd("EHLO ovf.test")[0], 250)
                for sz in bad_sizes:
                    c, lines = cli.cmd(f"MAIL FROM:<a@example.com> {sz}")
                    self.assertEqual(
                        c, 501,
                        f"Expected 501 for malformed ESMTP param {sz!r}, got {c} {lines}",
                    )
                cli.cmd("QUIT")
            finally:
                cli.close()
            self.assertEqual(be.conn_count, 0, "Malformed SIZE= must never touch backend")

            # Trigger each signed 64-bit ACL arithmetic overflow; must NOT wrap/evaluate-true or crash/UB!
            for rcpt in (
                "overflow-add@example.org",
                "overflow-sub@example.org",
                "overflow-mul@example.org",
                "overflow-div@example.org",
            ):
                cli = RawSMTPClient(p)
                try:
                    self.assertEqual(cli.read_reply()[0], 220)
                    self.assertEqual(cli.cmd("EHLO acl-ovf.test")[0], 250)
                    self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                    c, lines = cli.cmd(f"RCPT TO:<{rcpt}>")
                    self.assertNotEqual(
                        c, 550,
                        f"Overflow ACL rule for {rcpt} wrapped or evaluated non-null: {c} {lines}",
                    )
                    cli.cmd("QUIT")
                finally:
                    cli.close()

            # Normal delivery still works after overflow errors
            with smtplib.SMTP("127.0.0.1", p, timeout=15) as smtp:
                smtp.ehlo("post-ovf.test")
                smtp.sendmail("s@example.com", ["clean@example.org"], "Subject: Clean\r\n\r\nOK\r\n")
            self.assertEqual(len(be.messages), 1)
        finally:
            h.stop()
            be.close()

        # Confirm every overflow guard logged cleanly in mopherd stderr
        for expected in (
            "integer overflow in addition",
            "integer overflow in subtraction",
            "integer overflow in multiplication",
            "integer overflow in division",
        ):
            self.assertIn(expected, h.last_stderr, f"Missing overflow log {expected!r}:\n{h.last_stderr}")

    def test_03_control_socket_permissions_abuse_and_slot_exhaustion(self):
        """Control socket enforces 0600 mode, resists oversized/NUL/arg-flood payloads and slot exhaustion."""
        be = RecordingBackendMTA()
        p = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "ctrl_hardening",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'control_socket_permissions = 600\n',
            "eom accept\n",
            listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            # 1. Verify Unix control socket permissions are strictly 0600
            mode = stat.S_IMODE(os.stat(h.ctrl_sock).st_mode)
            self.assertEqual(mode, 0o600, f"Expected control socket mode 0600, got {oct(mode)}")

            # 2. Abuse probes: oversized payload, >MAXARGS tokens, embedded NUL, format strings
            probes = [
                b"A" * 5000 + b"\n",
                b"help " + (b"arg " * 25) + b"\n",
                b"greylist\x00dump\n",
                b"%n%s%p%x %n%s%p%x\n",
                b"\r\n",
            ]
            for payload in probes:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(5.0)
                    s.connect(h.ctrl_sock)
                    try:
                        s.sendall(payload)
                        s.shutdown(socket.SHUT_WR)
                        _ = s.recv(4096)
                    except (BrokenPipeError, ConnectionResetError):
                        pass

            # 3. Exhaust MAX_CLIENTS (10) with idle control sockets; verify SMTP unaffected & recovery works
            idle_socks = []
            try:
                for _ in range(10):
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(5.0)
                    s.connect(h.ctrl_sock)
                    idle_socks.append(s)
                # SMTP proxy must remain fully responsive while control slots are full
                with smtplib.SMTP("127.0.0.1", p, timeout=15) as smtp:
                    smtp.ehlo("ctrl-full.test")
                    smtp.sendmail("a@example.com", ["b@example.org"], "Subject: Alive\r\n\r\nOK\r\n")
                self.assertEqual(len(be.messages), 1)
            finally:
                for s in idle_socks:
                    s.close()

            # Allow server_main poll loop to reap closed idle clients, then verify mopherctl works
            time.sleep(0.3 if not ENABLE_VALGRIND else 1.0)
            res = run_cmd([MOPHERCTL, "-c", h.conf_path, "greylist", "dump"])
            self.assertEqual(res.returncode, 0)
        finally:
            h.stop()
            be.close()

    def test_04_hostile_rspamd_clamav_spamd_parsers_and_fail_closed(self):
        """Hostile Rspamd, ClamAV, and SpamD replies never crash/leak and fail closed."""
        be = RecordingBackendMTA()
        p = get_free_port()

        # Hostile Rspamd returning rotating malformed HTTP/JSON payloads, then a valid HAM reply
        rspamd_payloads = [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + (b"{" * 120) + (b"}" * 120),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n" + (b"A" * 64),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"score\":1",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"action\":\"\\uZZZZ\"}",
            b"NOT_HTTP_GARBAGE\x00\xff\xfe\r\n",
            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"score":0.2,"required_score":15.0,"action":"no action","symbols":{"HAM":{"score":0.0}}}',
        ]
        rspamd_idx = {"i": 0}

        class RawTCPResponder:
            def __init__(self, responses):
                self.responses = list(responses)
                self.idx = 0
                self.stop_evt = threading.Event()
                self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self.srv.bind(("127.0.0.1", 0))
                self.port = self.srv.getsockname()[1]
                self.srv.listen(16)
                self.srv.settimeout(0.2)
                self.thread = threading.Thread(target=self._run, daemon=True)
                self.thread.start()

            def _run(self):
                while not self.stop_evt.is_set():
                    try:
                        conn, _ = self.srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

            def _handle(self, conn):
                try:
                    conn.settimeout(2.0)
                    try:
                        conn.recv(65536)
                    except OSError:
                        pass
                    resp = self.responses[min(self.idx, len(self.responses) - 1)]
                    self.idx += 1
                    if resp:
                        conn.sendall(resp)
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

            def close(self):
                self.stop_evt.set()
                self.srv.close()
                self.thread.join(timeout=2)

        hostile_rspamd = RawTCPResponder(rspamd_payloads)
        hostile_clamav = RawTCPResponder([
            b"stream: " + (b"X" * 6000),              # oversized without NUL
            b"",                                      # empty EOF
            b"stream: EICAR FOUND\r\nstream: OK\x00", # spoofed multiline OK
            b"stream: Evil.Trojan.OK\x00",            # suffix-OK spoofing
            b"stream: OK\x00",                        # valid clean
        ])
        hostile_spamd = RawTCPResponder([
            b"SPAMD/",                                # truncated status
            b"SPAMD/1.1 0 EX_OK no_crlf_here",        # missing CRLF
            b"GARBAGE" * 1000,                        # oversized garbage
            b"SPAMD/1.1 0 EX_OK\r\nSpam: False ; 0.1 / 5.0\r\n\r\nCLEAN_RULE\r\n",
        ])

        acl = (
            'eom envrcpt_addr == "rspamd@example.org" && rspamd_action is null reject reply "451" message "Rspamd failed closed"\n'
            'eom envrcpt_addr == "clamav@example.org" && clamav_clean is null reject reply "451" message "ClamAV failed closed"\n'
            'eom envrcpt_addr == "spamd@example.org" && spamd_spam is null reject reply "451" message "SpamD failed closed"\n'
            'eom accept\n'
        )
        h = MopherProxyHarness(
            self.tmp.name, "hostile_scanners",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'rspamd_socket = "inet:{hostile_rspamd.port}@127.0.0.1"\n'
            f'clamav_socket = "inet:{hostile_clamav.port}@127.0.0.1"\n'
            f'spamd_socket = "inet:{hostile_spamd.port}@127.0.0.1"\n',
            acl,
            listen_port=p,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            def send_one(rcpt):
                cli = RawSMTPClient(p)
                try:
                    self.assertEqual(cli.read_reply()[0], 220)
                    self.assertEqual(cli.cmd("EHLO scan.test")[0], 250)
                    self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                    self.assertEqual(cli.cmd(f"RCPT TO:<{rcpt}>")[0], 250)
                    self.assertEqual(cli.cmd("DATA")[0], 354)
                    cli.send_raw("Subject: Probe\r\n\r\nBody\r\n.\r\n")
                    c, _ = cli.read_reply()
                    cli.cmd("QUIT")
                    return c
                finally:
                    cli.close()

            # 5 hostile Rspamd replies must all fail closed (451), then 6th valid HAM passes (250)
            for _ in range(5):
                self.assertEqual(send_one("rspamd@example.org"), 451)
            self.assertEqual(send_one("rspamd@example.org"), 250)

            # 4 hostile ClamAV replies must ALL fail closed (451), then 5th valid passes (250)
            for _ in range(4):
                self.assertEqual(send_one("clamav@example.org"), 451)
            self.assertEqual(send_one("clamav@example.org"), 250)

            # 3 hostile SpamD replies must all fail closed (451), then 4th valid passes (250)
            for _ in range(3):
                self.assertEqual(send_one("spamd@example.org"), 451)
            self.assertEqual(send_one("spamd@example.org"), 250)
        finally:
            h.stop()
            be.close()
            hostile_rspamd.close()
            hostile_clamav.close()
            hostile_spamd.close()

    def test_05_hostile_tls_smtps_wire_garbage_and_spool_cleanup(self):
        """Hostile non-TLS wire garbage on SMTPS, CVE-2011-0411 STARTTLS pipelining, and spool cleanup."""
        be = RecordingBackendMTA()
        p = get_free_port()
        ps = get_free_port()
        h = MopherProxyHarness(
            self.tmp.name, "tls_wire_abuse",
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'smtps_socket = "inet:{ps}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'tls_cert = "{self.pki["srv_crt"]}"\n'
            f'tls_key = "{self.pki["srv_key"]}"\n'
            f'spool_ram_threshold = 512\n',
            "eom accept\n",
            listen_port=p,
            smtps_port=ps,
        )
        h.start()
        if ENABLE_VALGRIND:
            time.sleep(0.3)
        try:
            # 1. Hostile wire payloads on implicit SMTPS port (plaintext HTTP, binary garbage, EOF)
            for garbage in (
                b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                bytes(range(256)) * 8,
                b"\x16\x03\x01\x00\x05\x01\x00",  # truncated TLS ClientHello
                b"",
            ):
                s = socket.create_connection(("127.0.0.1", ps), timeout=10)
                try:
                    s.settimeout(5)
                    if garbage:
                        try:
                            s.sendall(garbage)
                        except OSError:
                            pass
                    s.shutdown(socket.SHUT_WR)
                    try:
                        _ = s.recv(4096)
                    except OSError:
                        pass
                finally:
                    s.close()

            # 2. CVE-2011-0411: pipelined plaintext command immediately after STARTTLS
            s = socket.create_connection(("127.0.0.1", p), timeout=10)
            try:
                s.settimeout(5)
                self.assertTrue(s.recv(4096).startswith(b"220 "))
                s.sendall(b"EHLO pipe.test\r\n")
                ehlo_buf = b""
                while b"250 " not in ehlo_buf:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    ehlo_buf += chunk
                self.assertIn(b"STARTTLS", ehlo_buf)
                s.sendall(b"STARTTLS\r\nMAIL FROM:<injected@evil.test>\r\n")
                resp = s.recv(4096)
                # Must either reject or drop before accepting injected MAIL FROM
                self.assertNotIn(b"250 ", resp)
            finally:
                s.close()

            # 3. Disk-spilled message aborted mid-DATA + valid disk-spilled delivery -> spool dir empty
            cli = RawSMTPClient(p)
            try:
                self.assertEqual(cli.read_reply()[0], 220)
                self.assertEqual(cli.cmd("EHLO spill-abort.test")[0], 250)
                self.assertEqual(cli.cmd("MAIL FROM:<s@example.com>")[0], 250)
                self.assertEqual(cli.cmd("RCPT TO:<b@example.org>")[0], 250)
                self.assertEqual(cli.cmd("DATA")[0], 354)
                cli.send_raw("Subject: AbortSpill\r\n\r\n" + ("S" * 60 + "\r\n") * 80)
            finally:
                cli.close()

            ctx = ssl.create_default_context(cafile=self.pki["ca_crt"])
            with smtplib.SMTP_SSL("127.0.0.1", ps, timeout=20, context=ctx) as smtp:
                smtp.ehlo("post-abuse.test")
                body = ("V" * 60 + "\r\n") * 80
                smtp.sendmail("ok@example.com", ["bob@example.org"], f"Subject: ValidSpill\r\n\r\n{body}")
            self.assertEqual(len(be.messages), 1)
            self.assertEqual(os.listdir(h.spool_dir), [])
        finally:
            h.stop()
            be.close()


class TestSyslogLevels(unittest.TestCase):
    """Verify normalized syslog severities, log_level config, and -d override."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mopher_e2e_loglevel_")

    def tearDown(self):
        self.tmp.cleanup()

    def _run_one_message(self, name, extra_conf="", cli_log_level=None, acl=None):
        be = RecordingBackendMTA()
        p = get_free_port()
        conf = (
            f'listen_socket = "inet:{p}@127.0.0.1"\n'
            f'backend_socket = "inet:{be.port}@127.0.0.1"\n'
            f'backend_tls = "none"\n'
            + extra_conf
        )
        if acl is None:
            acl = (
                'eom 1 log "acl-default-level-msg"\n'
                'eom 1 accept\n'
            )
        h = MopherProxyHarness(
            self.tmp.name, name, conf, acl,
            listen_port=p, log_level=cli_log_level,
        )
        h.start()
        try:
            with smtplib.SMTP("127.0.0.1", p, timeout=15) as smtp:
                smtp.ehlo("client.loglevel.test")
                smtp.sendmail(
                    "alice@example.com", ["bob@example.org"],
                    "From: alice@example.com\r\nTo: bob@example.org\r\n"
                    "Subject: LogLevel\r\n\r\nhello\r\n",
                )
            self.assertEqual(len(be.messages), 1)
        finally:
            h.stop()
            be.close()
        return h.last_stderr

    def test_default_log_level_is_info(self):
        from integration_test import build_minimal_mmdb
        mmdb_path = os.path.join(self.tmp.name, "geoip_info.mmdb")
        build_minimal_mmdb(mmdb_path)
        err = self._run_one_message(
            "default_info",
            extra_conf=(
                'modules[geoip] = 1\n'
                f'geoip_database = "{mmdb_path}"\n'
            ),
            acl=(
                'connect geoip_country_code != "CH" reject\n'
                'eom 1 log "acl-default-level-msg"\n'
                'eom 1 accept\n'
            ),
        )
        self.assertIn("started", err)
        self.assertIn("host=", err)
        self.assertIn("geoip: country=Switzerland code=CH", err)
        self.assertIn("from=alice@example.com", err)
        self.assertIn("rcpt=bob@example.org", err)
        self.assertIn("acl-default-level-msg", err)
        self.assertIn("message accepted", err)
        self.assertIn("delivered", err)
        # Debug-level messages must remain suppressed at default LOG_INFO
        self.assertNotIn("acl: no match in", err)
        self.assertNotIn("acl: no rules for", err)

    def test_log_level_err_suppresses_operational_logs(self):
        from integration_test import build_minimal_mmdb
        mmdb_path = os.path.join(self.tmp.name, "geoip_err.mmdb")
        build_minimal_mmdb(mmdb_path)
        err = self._run_one_message(
            "conf_err",
            extra_conf=(
                'log_level = LOG_ERR\n'
                'modules[geoip] = 1\n'
                f'geoip_database = "{mmdb_path}"\n'
            ),
            acl=(
                'connect geoip_country_code != "CH" reject\n'
                'eom 1 log "acl-default-level-msg"\n'
                'eom 1 accept\n'
            ),
        )
        for token in (
            "started", "terminated", "host=", "geoip: country=",
            "from=alice@example.com", "rcpt=bob@example.org",
            "acl-default-level-msg", "message accepted",
            "delivered", "match: stage=",
        ):
            self.assertNotIn(token, err, f"unexpected operational log at LOG_ERR: {token}")

    def test_cli_d_overrides_conf_log_level(self):
        err = self._run_one_message(
            "cli_override",
            extra_conf="log_level = LOG_ERR\n",
            cli_log_level=6,
        )
        self.assertIn("host=", err)
        self.assertIn("from=alice@example.com", err)
        self.assertIn("delivered", err)

    def test_invalid_log_level_rejected(self):
        conf_path = os.path.join(self.tmp.name, "bad_loglevel.conf")
        acl_path = os.path.join(self.tmp.name, "bad_loglevel.acl")
        with open(acl_path, "w") as f:
            f.write("")
        with open(conf_path, "w") as f:
            f.write(
                f'acl_path = "{acl_path}"\n'
                f'log_level = 99\n'
            )
        proc = subprocess.run(
            [MOPHERD, "-C", "-c", conf_path],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid log_level", proc.stderr)


def main():
    global ENABLE_VALGRIND, VALGRIND_TOOL
    parser = argparse.ArgumentParser(description="Two-sided Python E2E test suite for mopherd SMTP proxy")
    parser.add_argument("--valgrind", action="store_true", help="Run mopherd instances under hardened Valgrind profile")
    parser.add_argument(
        "--valgrind-tool",
        choices=VG_SUPPORTED_TOOLS,
        default="memcheck",
        help="Valgrind tool to use with --valgrind (default: memcheck)",
    )
    args, remaining = parser.parse_known_args()
    ENABLE_VALGRIND = args.valgrind
    VALGRIND_TOOL = args.valgrind_tool

    unittest.main(argv=[sys.argv[0]] + remaining, verbosity=2)


if __name__ == "__main__":
    main()
