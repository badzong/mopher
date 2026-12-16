#!/usr/bin/env python3
"""
End-to-end integration and security test suite for mopherd / mopherctl.

Supports running mopherd under Valgrind (--valgrind) to verify memory safety
across configuration parsing, ACL evaluation, control socket handling,
libmilter protocol callbacks, SQLite3/memdb persistence, and filter modules
(base, string, random, counter, hitlist, clamav, spamd, p0f, geoip, greylist,
msgmod, spf, dkim, dmarc, arc).
"""

import argparse
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

MOPHERD = "/usr/sbin/mopherd"
MOPHERCTL = "/usr/sbin/mopherctl"
MODULE_DIR = "/usr/lib/mopher"

# Sendmail Milter v6 protocol constants
SMFIC_ABORT = b"A"
SMFIC_BODY = b"B"
SMFIC_CONNECT = b"C"
SMFIC_MACRO = b"D"
SMFIC_BODYEOB = b"E"
SMFIC_HELO = b"H"
SMFIC_HEADER = b"L"
SMFIC_MAIL = b"M"
SMFIC_EOH = b"N"
SMFIC_OPTNEG = b"O"
SMFIC_QUIT = b"Q"
SMFIC_RCPT = b"R"
SMFIC_DATA = b"T"

SMFIR_ACCEPT = b"a"
SMFIR_CONTINUE = b"c"
SMFIR_DISCARD = b"d"
SMFIR_ADDHEADER = b"h"
SMFIR_CHGHEADER = b"m"
SMFIR_PROGRESS = b"p"
SMFIR_REJECT = b"r"
SMFIR_TEMPFAIL = b"t"
SMFIR_REPLYCODE = b"y"

SMFIA_INET = b"4"

# p0f v3 protocol constants
P0F_QUERY_MAGIC = 0x50304601
P0F_RESP_MAGIC = 0x50304602
P0F_STATUS_OK = 0x10
P0F_STATUS_NOMATCH = 0x20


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


def build_minimal_mmdb(path):
    """
    Build a minimal valid MaxMind DB (v2.0) IPv4/IPv6 file mapping
    198.51.100.0/24 -> country { iso_code: 'CH', names: { en: 'Switzerland' } }.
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
        # extended type 9 (uint64) => top 3 bits = 0, low 5 bits = size, next byte = 9 - 7 = 2
        if val == 0:
            return bytes([0, 2])
        b = val.to_bytes(8, "big").lstrip(b"\x00")
        return bytes([len(b), 2]) + b

    def encode_array(items):
        # extended type 11 (array) => top 3 bits = 0, low 5 bits = len, next byte = 11 - 7 = 4
        assert len(items) < 29
        out = bytearray([len(items), 4])
        for v in items:
            out.extend(v)
        return bytes(out)

    def encode_map(items):
        # extended type 7 (map) => top 3 bits = 0, low 5 bits = len, next byte = 7 - 7 = 0
        assert len(items) < 29
        out = bytearray([len(items), 0])
        for k, v in items:
            out.extend(encode_str(k))
            out.extend(v)
        return bytes(out)

    # Record data for Switzerland at offset 0 of data section (after 16-byte separator)
    names_map = encode_map([("en", encode_str("Switzerland"))])
    country_map = encode_map([
        ("iso_code", encode_str("CH")),
        ("names", names_map),
    ])
    record_data = encode_map([("country", country_map)])

    # Build a 24-bit record-size IPv4-in-IPv6 trie for ::ffff:198.51.100.0/120
    # and also IPv4-mapped / pure 32-bit IPv4 (::198.51.100.0/120 in MMDB!)
    # Per MMDB spec, IPv4 addresses in an IPv6 tree live at ::/96 (96 zero bits + 32 IPv4 bits).
    # We'll walk bits 0..119 for ::198.51.100.0/120 -> 120 nodes.
    ipv4_bits = [0] * 96 + [
        (val >> (7 - bit)) & 1
        for val in (198, 51, 100)
        for bit in range(8)
    ]
    node_count = len(ipv4_bits)  # 120 nodes, indices 0..119
    # Data pointer value = node_count + 16 + offset_in_data_section (offset 0)
    data_ptr = node_count + 16

    # Each node has two 24-bit (3-byte) big-endian records (left=0, right=1).
    # Missing entry = node_count.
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
        self.srv.listen(8)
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
            with conn:
                conn.settimeout(5.0)
                data = bytearray()
                # Expect zINSTREAM\0 then 4-byte length chunks ending with 0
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
        self.srv.listen(8)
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
                # Deliberately split TCP response into two writes to test spamd_read_all()
                conn.sendall(b"SPAMD/1.1 0 EX_OK\r\n")
                time.sleep(0.02)
                if b"SPAM-TRIGGER" in body:
                    conn.sendall(b"Spam: True ; 8.5 / 5.0\r\n\r\nTEST_RULE_A,TEST_RULE_B\r\n")
                else:
                    conn.sendall(b"Spam: False ; 0.1 / 5.0\r\n\r\nHAM_RULE\r\n")

    def close(self):
        self.stop_evt.set()
        self.srv.close()
        self.thread.join(timeout=2)


class MockP0f:
    def __init__(self, sock_path):
        self.sock_path = sock_path
        self.stop_evt = threading.Event()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        self.srv.bind(sock_path)
        self.srv.listen(8)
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
            with conn:
                conn.settimeout(5.0)
                q = b""
                while len(q) < 21:
                    chunk = conn.recv(21 - len(q))
                    if not chunk:
                        break
                    q += chunk
                if len(q) != 21:
                    continue
                magic, addr_type, addr = struct.unpack("<IB16s", q)
                assert magic == P0F_QUERY_MAGIC
                ip = socket.inet_ntoa(addr[:4]) if addr_type == 4 else ""
                if ip == "198.51.100.10":
                    # Deliberately fill all 32 bytes of os_name (no trailing NUL!) to test NUL-termination hardening
                    os_name = b"Linux-32-bytes-no-nul-terminator"
                    assert len(os_name) == 32
                    os_flavor = b"6.1".ljust(32, b"\x00")
                    empty = b"\x00" * 32
                    resp = struct.pack(
                        "<IIIIIIIIIhBB32s32s32s32s32s32s",
                        P0F_RESP_MAGIC, P0F_STATUS_OK,
                        1700000000, 1700000100, 5, 120, 7, 0, 0,
                        4, 0, 0,
                        os_name, os_flavor, empty, empty,
                        b"Ethernet".ljust(32, b"\x00"), empty,
                    )
                else:
                    empty = b"\x00" * 32
                    resp = struct.pack(
                        "<IIIIIIIIIhBB32s32s32s32s32s32s",
                        P0F_RESP_MAGIC, P0F_STATUS_NOMATCH,
                        0, 0, 0, 0, 0, 0, 0,
                        -1, 0, 0,
                        empty, empty, empty, empty, empty, empty,
                    )
                conn.sendall(resp)

    def close(self):
        self.stop_evt.set()
        self.srv.close()
        self.thread.join(timeout=2)
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)


class MilterClient:
    """Minimal Sendmail Milter v6 wire-protocol client."""

    def __init__(self, sock_path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(15.0)
        self.sock.connect(sock_path)

    def send_pkt(self, cmd, data=b""):
        pkt = struct.pack("!I", len(data) + 1) + cmd + data
        self.sock.sendall(pkt)

    def recv_pkt(self):
        hdr = b""
        while len(hdr) < 4:
            chunk = self.sock.recv(4 - len(hdr))
            if not chunk:
                raise EOFError("Milter closed connection unexpectedly")
            hdr += chunk
        plen = struct.unpack("!I", hdr)[0]
        body = b""
        while len(body) < plen:
            chunk = self.sock.recv(plen - len(body))
            if not chunk:
                raise EOFError("Truncated milter packet")
            body += chunk
        return body[:1], body[1:]

    def negotiate(self):
        # Version 6, all actions (0x1ff), protocol 0
        self.send_pkt(SMFIC_OPTNEG, struct.pack("!III", 6, 0x1FF, 0))
        cmd, _ = self.recv_pkt()
        assert cmd == SMFIC_OPTNEG, f"Expected OPTNEG, got {cmd!r}"

    def send_macros(self, stage_cmd, macros):
        payload = bytearray(stage_cmd)
        for k, v in macros.items():
            payload.extend(k.encode() + b"\x00" + v.encode() + b"\x00")
        self.send_pkt(SMFIC_MACRO, bytes(payload))

    def send_session(self, ip, hostname, helo, mail_from, rcpt_to, headers, body, qid="QTEST001"):
        actions = []
        self.negotiate()

        # CONNECT
        self.send_pkt(
            SMFIC_CONNECT,
            hostname.encode() + b"\x00" + SMFIA_INET + struct.pack("!H", 2525) + ip.encode() + b"\x00",
        )
        cmd, data = self.recv_pkt()
        if cmd != SMFIR_CONTINUE:
            return cmd, data, actions

        # HELO
        self.send_pkt(SMFIC_HELO, helo.encode() + b"\x00")
        cmd, data = self.recv_pkt()
        if cmd != SMFIR_CONTINUE:
            return cmd, data, actions

        # MAIL FROM
        self.send_macros(SMFIC_MAIL, {"i": qid})
        self.send_pkt(SMFIC_MAIL, mail_from.encode() + b"\x00")
        cmd, data = self.recv_pkt()
        if cmd != SMFIR_CONTINUE:
            return cmd, data, actions

        # RCPT TO
        self.send_pkt(SMFIC_RCPT, rcpt_to.encode() + b"\x00")
        cmd, data = self.recv_pkt()
        if cmd != SMFIR_CONTINUE:
            return cmd, data, actions

        # DATA
        self.send_pkt(SMFIC_DATA)
        cmd, data = self.recv_pkt()
        if cmd != SMFIR_CONTINUE:
            return cmd, data, actions

        # HEADERS
        for hk, hv in headers:
            self.send_pkt(SMFIC_HEADER, hk.encode() + b"\x00" + hv.encode() + b"\x00")
            cmd, data = self.recv_pkt()
            if cmd != SMFIR_CONTINUE:
                return cmd, data, actions

        # EOH
        self.send_pkt(SMFIC_EOH)
        cmd, data = self.recv_pkt()
        if cmd != SMFIR_CONTINUE:
            return cmd, data, actions

        # BODY
        self.send_pkt(SMFIC_BODY, body)
        cmd, data = self.recv_pkt()
        if cmd != SMFIR_CONTINUE:
            return cmd, data, actions

        # EOB -> may return multiple modification packets before final verdict
        self.send_pkt(SMFIC_BODYEOB)
        while True:
            cmd, data = self.recv_pkt()
            if cmd in (SMFIR_ADDHEADER, SMFIR_CHGHEADER, SMFIR_PROGRESS):
                actions.append((cmd, data))
                continue
            return cmd, data, actions

    def close(self):
        try:
            self.send_pkt(SMFIC_QUIT)
        except OSError:
            pass
        self.sock.close()


def check_binary_hardening():
    log("Checking ELF GNU_STACK hardening and modernized library linkages...")
    for binary in (MOPHERD, MOPHERCTL):
        res = run_cmd(["readelf", "-lW", binary])
        m = re.search(r"GNU_STACK\s+.*\s(RW[E ]?)\s", res.stdout)
        assert m is not None, f"GNU_STACK not found in {binary}"
        assert "E" not in m.group(1), f"Executable stack detected in {binary}: {m.group(1)}"

    ldd_mopherd = run_cmd(["ldd", MOPHERD]).stdout
    assert "libidn2.so" in ldd_mopherd, f"mopherd not linked against libidn2:\n{ldd_mopherd}"
    assert "libidn.so" not in ldd_mopherd, f"Legacy libidn still linked:\n{ldd_mopherd}"
    assert "libcrypto.so" in ldd_mopherd, f"OpenSSL libcrypto not linked:\n{ldd_mopherd}"

    geoip_so = os.path.join(MODULE_DIR, "geoip.so")
    ldd_geoip = run_cmd(["ldd", geoip_so]).stdout
    assert "libmaxminddb.so" in ldd_geoip, f"geoip.so not linked against libmaxminddb:\n{ldd_geoip}"
    assert "libGeoIP.so" not in ldd_geoip, f"Legacy libGeoIP still linked:\n{ldd_geoip}"

    expected_mods = [
        "base.so", "clamav.so", "counter.so", "dblog.so", "dnsbl.so",
        "hitlist.so", "memdb.so", "p0f.so", "random.so", "spamd.so",
        "string.so", "spf.so", "dkim.so", "dmarc.so", "arc.so",
        "bdb.so", "sakila.so", "pgsql.so", "mongodb.so", "lite.so", "geoip.so",
    ]
    for mod in expected_mods:
        path = os.path.join(MODULE_DIR, mod)
        assert os.path.isfile(path), f"Missing compiled module: {path}"
    log(f"Hardening & {len(expected_mods)} modules verified.")


def valgrind_prefix(vg_log, enable_vg):
    if not enable_vg:
        return []
    supp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "valgrind.supp")
    cmd = [
        "valgrind",
        "--error-exitcode=99",
        "--leak-check=full",
        "--show-leak-kinds=definite",
        "--errors-for-leak-kinds=definite",
        "--track-origins=yes",
        f"--log-file={vg_log}",
    ]
    if os.path.isfile(supp):
        cmd.append(f"--suppressions={supp}")
    return cmd


def check_valgrind_log(vg_log, label):
    with open(vg_log, "r", errors="replace") as f:
        text = f.read()
    m = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors", text)
    if not m or int(m.group(1)) != 0:
        raise AssertionError(f"Valgrind reported errors for {label}:\n{text}")
    log(f"Valgrind clean (0 errors) for {label}.")


def test_config_and_acl_cli(tmpdir, enable_vg):
    log("Testing mopherd -C config/ACL validation and error handling...")
    inc_conf = os.path.join(tmpdir, "included.conf")
    with open(inc_conf, "w") as f:
        f.write("connect_timeout = 5\n")

    valid_conf = os.path.join(tmpdir, "valid.conf")
    valid_acl = os.path.join(tmpdir, "valid.acl")
    with open(valid_conf, "w") as f:
        f.write(
            f'mopherd_user = "root"\n'
            f'mopherd_group = "root"\n'
            f'include {inc_conf}\n'
            f'acl_path = "{valid_acl}"\n'
            f'control_socket = "unix:{tmpdir}/c.sock"\n'
            f'milter_socket = "unix:{tmpdir}/m.sock"\n'
        )
    with open(valid_acl, "w") as f:
        f.write(
            'connect continue\n'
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
            f"mopherd -C failed ({res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}{vg_txt}"
        )
    if enable_vg:
        check_valgrind_log(vg_log, "mopherd -C (valid)")

    # Type confusion regression: integer config assigned a string must fail cleanly
    bad_type_conf = os.path.join(tmpdir, "bad_type.conf")
    with open(bad_type_conf, "w") as f:
        f.write(f'acl_path = "{valid_acl}"\nconnect_timeout = "not_an_integer"\n')
    res = run_cmd([MOPHERD, "-C", "-c", bad_type_conf], check=False)
    assert res.returncode != 0, "Expected type mismatch config to fail!"

    # Format string regression in ACL syntax error
    bad_acl = os.path.join(tmpdir, "bad.acl")
    bad_acl_conf = os.path.join(tmpdir, "bad_acl.conf")
    with open(bad_acl, "w") as f:
        f.write('connect: %s%n%p%x\n')
    with open(bad_acl_conf, "w") as f:
        f.write(f'acl_path = "{bad_acl}"\n')
    res = run_cmd([MOPHERD, "-C", "-c", bad_acl_conf], check=False)
    assert res.returncode != 0 and res.returncode != -11, f"ACL syntax error crashed: {res.returncode}"
    log("mopherd -C validation tests passed.")


def test_live_daemon(tmpdir, enable_vg):
    log("Starting mock backends (clamd, spamd, p0f) and generating test .mmdb...")
    clamd_sock = os.path.join(tmpdir, "clamd.sock")
    p0f_sock = os.path.join(tmpdir, "p0f.sock")
    milter_sock = os.path.join(tmpdir, "milter.sock")
    ctrl_sock = os.path.join(tmpdir, "ctrl.sock")
    pid_file = os.path.join(tmpdir, "mopherd.pid")
    mmdb_path = os.path.join(tmpdir, "test.mmdb")
    sqlite_greylist = os.path.join(tmpdir, "greylist.sqlite3")
    sqlite_hitlist = os.path.join(tmpdir, "hitlist.sqlite3")

    build_minimal_mmdb(mmdb_path)
    clamd = MockClamd(clamd_sock)
    spamd = MockSpamd()
    p0f = MockP0f(p0f_sock)

    conf_path = os.path.join(tmpdir, "live.conf")
    acl_path = os.path.join(tmpdir, "live.acl")

    with open(conf_path, "w") as f:
        f.write(f"""
mopherd_user = "root"
mopherd_group = "root"
acl_path = "{acl_path}"
milter_socket = "unix:{milter_sock}"
control_socket = "unix:{ctrl_sock}"
clamav_socket = "unix:{clamd_sock}"
spamd_socket = "inet:{spamd.port}@127.0.0.1"
p0f_socket = "unix:{p0f_sock}"
modules[geoip] = 1
geoip_database = "{mmdb_path}"
mopher_header = 1
mopher_header_name = "X-mopher"
watchdog_stage_timeout = 30

table[greylist] = {{
    driver = "sqlite3",
    path = "{sqlite_greylist}"
}}

table[test_hits] = {{
    driver = "sqlite3",
    path = "{sqlite_hitlist}"
}}

hitlist[test_hits] = {{
    keys = ( "hostaddr" ),
    timeout = 3600
}}
""")

    with open(acl_path, "w") as f:
        f.write("""
# Exercise string.so, base.so, address prefix, random, p0f, geoip
connect lower("HELLO") != "hello" reject reply "550" message "lower failed 1"
connect lower("HELLO") != "hello" reject reply "550" message "lower failed 2"
connect strlen("hello") != 5 reject reply "550" message "strlen failed"
connect strcmp("a", "b") >= 0 reject reply "550" message "strcmp failed"
connect mailaddr("Test <User@Example.COM>") != "User@Example.COM" reject reply "550" message "mailaddr failed"
connect type(42) != "INT" reject reply "550" message "type failed"
connect size("abc") != 4 reject reply "550" message "size failed"
connect cast(INT, "42") != 42 reject reply "550" message "cast failed"
connect 192.168.1.5 / 24 != 192.168.1.0 reject reply "550" message "prefix failed"
connect random() < 0 reject reply "550" message "random failed"
connect hostaddr == 198.51.100.10 && (geoip_country_code is null || geoip_country_code != "CH") reject reply "550" message "geoip cc failed"
connect hostaddr == 198.51.100.10 && (geoip_country_name is null || geoip_country_name != "Switzerland") reject reply "550" message "geoip cn failed"
connect hostaddr == 198.51.100.10 && p0f_status != P0F_OK reject reply "550" message "p0f ok failed"
connect hostaddr == 198.51.100.20 && p0f_status != P0F_NO_MATCH reject reply "550" message "p0f nomatch failed"
connect continue

envrcpt hostaddr == 198.51.100.20 greylist delay 10s reply "451" xcode "4.7.1" message "Greylisted for test"
envrcpt continue

eom !(clamav_virus is null) reject reply "550" xcode "5.7.1" message "Virus detected"
eom spamd_spam == 1 && spamd_score >= 5.0 && "TEST_RULE_A" in spamd_symbols reject reply "550" xcode "5.7.1" message "Spam rejected"
eom !("HAM_RULE" in spamd_symbols) reject reply "550" message "Ham rule missing"
eom test_hits < 1 reject reply "550" message "Hitlist failed"
eom add header "X-Test-Hits" value cast(STRING, test_hits)
eom add header "X-Test-GeoIP" value geoip_country_code
eom accept
""")

    vg_log = os.path.join(tmpdir, "vg_daemon.log")
    daemon_cmd = valgrind_prefix(vg_log, enable_vg) + [
        MOPHERD, "-f", "-c", conf_path, "-p", pid_file
    ]
    log(f"Launching mopherd ({'Valgrind' if enable_vg else 'native'})...")
    proc = subprocess.Popen(
        daemon_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        # Wait for both sockets to appear (Valgrind startup can take a few seconds)
        deadline = time.time() + (45.0 if enable_vg else 10.0)
        while time.time() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise AssertionError(
                    f"mopherd exited early ({proc.returncode})\nSTDOUT:\n{out}\nSTDERR:\n{err}"
                )
            if os.path.exists(milter_sock) and os.path.exists(ctrl_sock):
                break
            time.sleep(0.1)
        assert os.path.exists(milter_sock), "Timed out waiting for milter socket"
        assert os.path.exists(ctrl_sock), "Timed out waiting for control socket"
        log("mopherd is up and listening on milter + control sockets.")

        # 1. Control socket + mopherctl + format-string security probes
        log("Testing mopherctl & control socket hardening...")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5.0)
            s.connect(ctrl_sock)
            s.sendall(b"help\n")
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                c = s.recv(4096)
                if not c:
                    break
                chunks.append(c)
            help_out = b"".join(chunks).decode(errors="replace")
        assert "greylist" in help_out or "dump" in help_out, f"Unexpected help output: {help_out!r}"

        res = run_cmd([MOPHERCTL, "-c", conf_path, "greylist", "dump"])
        assert res.returncode == 0

        for probe in (b"%n%s%p%x\n", b"   \t  \n", b"", b"unknown_cmd %n%n%n\n"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5.0)
                s.connect(ctrl_sock)
                if probe:
                    s.sendall(probe)
                s.shutdown(socket.SHUT_WR)
                _ = s.recv(4096)

        # 2. Clean HAM transaction (exercising base, string, random, geoip, p0f, clamav, spamd, hitlist, msgmod, X-mopher)
        log("Testing clean HAM milter transaction...")
        mc = MilterClient(milter_sock)
        verdict, vdata, actions = mc.send_session(
            ip="198.51.100.10",
            hostname="mail.example.com",
            helo="mail.example.com",
            mail_from="<Alice@Example.COM>",
            rcpt_to="<bob@example.org>",
            headers=[("From", "Alice <alice@example.com>"), ("Subject", "Hello World")],
            body=b"This is a clean test message.\r\n",
            qid="QHAM001",
        )
        mc.close()
        assert verdict == SMFIR_ACCEPT, f"Expected ACCEPT for HAM, got {verdict!r} {vdata!r} actions={actions!r}"
        added = [d for c, d in actions if c == SMFIR_ADDHEADER]
        changed = [d for c, d in actions if c == SMFIR_CHGHEADER]
        assert any(b"X-Test-Hits\x001\x00" == a for a in added), f"Expected X-Test-Hits=1, got {added!r}"
        assert any(b"X-Test-GeoIP\x00CH\x00" == a for a in added), f"Expected X-Test-GeoIP=CH, got {added!r}"
        assert any(b"X-mopher" in c for c in changed), f"Expected X-mopher header, got {changed!r}"

        # 3. Second HAM transaction: hitlist counter must persist and increment to 2
        log("Testing hitlist persistence across transactions...")
        mc = MilterClient(milter_sock)
        verdict, vdata, actions = mc.send_session(
            ip="198.51.100.10",
            hostname="mail.example.com",
            helo="mail.example.com",
            mail_from="<Alice@Example.COM>",
            rcpt_to="<bob@example.org>",
            headers=[("From", "Alice <alice@example.com>"), ("Subject", "Hello Again")],
            body=b"Second clean message.\r\n",
            qid="QHAM002",
        )
        mc.close()
        assert verdict == SMFIR_ACCEPT, f"Expected ACCEPT for HAM 2, got {verdict!r}"
        added = [d for c, d in actions if c == SMFIR_ADDHEADER]
        assert any(b"X-Test-Hits\x002\x00" == a for a in added), f"Expected X-Test-Hits=2, got {added!r}"

        # 4. ClamAV virus rejection
        log("Testing ClamAV virus detection & rejection...")
        mc = MilterClient(milter_sock)
        verdict, vdata, actions = mc.send_session(
            ip="198.51.100.10",
            hostname="mail.example.com",
            helo="mail.example.com",
            mail_from="<sender@example.com>",
            rcpt_to="<bob@example.org>",
            headers=[("Subject", "Attachment")],
            body=b"Payload containing EICAR-TEST-MARKER signature\r\n",
            qid="QVIRUS1",
        )
        mc.close()
        assert verdict == SMFIR_REPLYCODE and vdata.startswith(b"550 ") and b"Virus detected" in vdata, (
            f"Expected 550 Virus detected reply, got {verdict!r} {vdata!r} actions={actions!r}"
        )

        # 5. SpamAssassin spam rejection (multi-segment TCP response)
        log("Testing SpamAssassin spam detection & rejection...")
        mc = MilterClient(milter_sock)
        verdict, vdata, actions = mc.send_session(
            ip="198.51.100.10",
            hostname="mail.example.com",
            helo="mail.example.com",
            mail_from="<spammer@example.com>",
            rcpt_to="<bob@example.org>",
            headers=[("Subject", "SPAM-TRIGGER buy now")],
            body=b"Spam body text.\r\n",
            qid="QSPAM01",
        )
        mc.close()
        assert verdict == SMFIR_REPLYCODE and vdata.startswith(b"550 ") and b"Spam rejected" in vdata, (
            f"Expected 550 Spam rejected reply, got {verdict!r} {vdata!r} actions={actions!r}"
        )

        # 6. p0f NOMATCH + Greylist TEMPFAIL + mopherctl greylist dump verification
        log("Testing p0f NOMATCH, greylist TEMPFAIL, and mopherctl greylist dump...")
        mc = MilterClient(milter_sock)
        verdict, vdata, actions = mc.send_session(
            ip="198.51.100.20",
            hostname="new.example.net",
            helo="new.example.net",
            mail_from="<new@example.net>",
            rcpt_to="<bob@example.org>",
            headers=[("Subject", "First try")],
            body=b"Greylist test.\r\n",
            qid="QGREY01",
        )
        mc.close()
        assert verdict == SMFIR_REPLYCODE and vdata.startswith(b"451 ") and b"Greylisted" in vdata, (
            f"Expected 451 Greylisted reply, got {verdict!r} {vdata!r} actions={actions!r}"
        )

        res = run_cmd([MOPHERCTL, "-c", conf_path, "greylist", "dump"])
        assert "example.net: new@example.net > bob@example.org" in res.stdout, (
            f"Expected greylist entry in dump:\n{res.stdout}"
        )
        assert "status=defer" in res.stdout, f"Expected status=defer in dump:\n{res.stdout}"

        # Also test mopherctl greylist pass (sets delay satisfied + visa) and verify retry is accepted
        run_cmd([MOPHERCTL, "-c", conf_path, "greylist", "pass", "example.net", "new@example.net", "bob@example.org"])
        res = run_cmd([MOPHERCTL, "-c", conf_path, "greylist", "dump"])
        assert "delay=10/10" in res.stdout, f"Expected delay=10/10 after greylist pass:\n{res.stdout}"

        mc = MilterClient(milter_sock)
        verdict, vdata, actions = mc.send_session(
            ip="198.51.100.20",
            hostname="new.example.net",
            helo="new.example.net",
            mail_from="<new@example.net>",
            rcpt_to="<bob@example.org>",
            headers=[("Subject", "Retry after greylist pass")],
            body=b"Greylist retry body.\r\n",
            qid="QGREY02",
        )
        mc.close()
        assert verdict == SMFIR_ACCEPT, f"Expected ACCEPT after greylist pass, got {verdict!r} {vdata!r}"
        log("All live milter & mopherctl integration scenarios passed!")

        # 7. Clean SIGTERM shutdown
        log("Sending SIGTERM for clean shutdown...")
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
            check_valgrind_log(vg_log, "mopherd live daemon")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                out, err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate(timeout=5)
            if err:
                print(f"[mopherd stderr]\n{err}", file=sys.stderr)
        clamd.close()
        spamd.close()
        p0f.close()


def main():
    parser = argparse.ArgumentParser(description="mopher integration test suite")
    parser.add_argument(
        "--valgrind",
        action="store_true",
        help="Run mopherd under Valgrind memcheck and fail on any errors/definite leaks",
    )
    args = parser.parse_args()

    check_binary_hardening()
    with tempfile.TemporaryDirectory(prefix="mopher_int_") as tmpdir:
        test_config_and_acl_cli(tmpdir, args.valgrind)
        test_live_daemon(tmpdir, args.valgrind)

    log("ALL INTEGRATION TESTS PASSED!")


if __name__ == "__main__":
    main()
