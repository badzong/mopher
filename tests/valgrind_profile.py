#!/usr/bin/env python3
"""
Shared hardened Valgrind test profile for mopher unit, integration, and E2E tests.

Provides:
- Hardened Memcheck profile:
    * Heap poisoning (--malloc-fill=0xa5, --free-fill=0x5a) to expose
      uninitialized reads, missing NUL terminators, and use-after-free.
    * Enlarged 64-byte heap redzones (--redzone-size=64) to catch wider
      heap buffer overflows and underflows.
    * Enlarged freelist quarantine (--freelist-vol=100MB) to catch temporal
      use-after-free and double-free bugs across request lifecycles.
    * Strict sub-word out-of-bounds read checks (--partial-loads-ok=no) and
      exact bit-level uninitialized tracking (--expensive-definedness-checks=yes).
    * Expanded leak enforcement (definite + indirect + possible) and
      retained debuginfo across dlclose()d modules (--keep-debuginfo=yes).
    * File descriptor leak tracking (--track-fds=yes) enforced by log parser.
- Helgrind profile (--tool=helgrind):
    * Detects multi-threaded data races, lock-order inversions (deadlocks),
      and pthread API misuse.

Can also be invoked directly as a wrapper:
    python3 tests/valgrind_profile.py [--tool memcheck|helgrind] [--label NAME] -- <cmd...>
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SUPPORTED_TOOLS = ("memcheck", "helgrind", "drd")


def build_valgrind_cmd(vg_log, enable_vg, tool="memcheck", extra_args=None):
    if not enable_vg:
        return []
    if tool not in SUPPORTED_TOOLS:
        raise ValueError(f"Unsupported Valgrind tool: {tool!r} (expected one of {SUPPORTED_TOOLS})")

    if tool == "memcheck":
        supp = os.path.join(TESTS_DIR, "valgrind.supp")
        cmd = [
            "valgrind",
            "--tool=memcheck",
            "--error-exitcode=99",
            "--vgdb=no",
            "--leak-check=full",
            "--leak-resolution=high",
            "--show-leak-kinds=definite,indirect,possible",
            "--errors-for-leak-kinds=definite,indirect,possible",
            "--track-origins=yes",
            "--expensive-definedness-checks=yes",
            "--partial-loads-ok=no",
            "--malloc-fill=0xa5",
            "--free-fill=0x5a",
            "--redzone-size=64",
            "--freelist-vol=100000000",
            "--freelist-big-blocks=10000000",
            "--show-mismatched-frees=yes",
            "--keep-debuginfo=yes",
            "--num-callers=32",
            "--read-inline-info=yes",
            "--track-fds=yes",
            "--error-limit=no",
            "-s",
            f"--log-file={vg_log}",
        ]
    elif tool == "helgrind":
        supp = os.path.join(TESTS_DIR, "helgrind.supp")
        cmd = [
            "valgrind",
            "--tool=helgrind",
            "--error-exitcode=99",
            "--vgdb=no",
            "--history-level=full",
            "--keep-debuginfo=yes",
            "--num-callers=32",
            "--read-inline-info=yes",
            "--error-limit=no",
            "-s",
            f"--log-file={vg_log}",
        ]
    else:
        supp = os.path.join(TESTS_DIR, "drd.supp")
        cmd = [
            "valgrind",
            "--tool=drd",
            "--error-exitcode=99",
            "--vgdb=no",
            "--check-stack-var=yes",
            "--keep-debuginfo=yes",
            "--num-callers=32",
            "--read-inline-info=yes",
            "--error-limit=no",
            "-s",
            f"--log-file={vg_log}",
        ]

    if os.path.isfile(supp):
        cmd.append(f"--suppressions={supp}")
    if extra_args:
        cmd.extend(extra_args)
    return cmd


def check_valgrind_log(vg_log, label, tool="memcheck", check_fds=True, max_extra_fds=0):
    with open(vg_log, "r", errors="replace") as f:
        text = f.read()

    m = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors", text)
    if not m or int(m.group(1)) != 0:
        raise AssertionError(f"Valgrind ({tool}) reported errors for {label}:\n{text}")

    if tool == "memcheck":
        for kind in ("definitely lost", "indirectly lost", "possibly lost"):
            lm = re.search(rf"{kind}:\s*([0-9,]+)\s+bytes\s+in\s+([0-9,]+)\s+blocks", text)
            if lm:
                nbytes = int(lm.group(1).replace(",", ""))
                nblocks = int(lm.group(2).replace(",", ""))
                if nbytes != 0 or nblocks != 0:
                    raise AssertionError(
                        f"Valgrind ({tool}) reported {kind} ({nbytes} bytes in {nblocks} blocks) "
                        f"for {label}:\n{text}"
                    )

        if check_fds:
            fm = re.search(
                r"FILE DESCRIPTORS:\s*(\d+)\s+open(?:\s+\((\d+)\s+std\))?\s+at exit\.",
                text,
            )
            if not fm:
                raise AssertionError(
                    f"Valgrind ({tool}) FD summary missing for {label}:\n{text}"
                )
            open_fds = int(fm.group(1))
            std_fds = int(fm.group(2)) if fm.group(2) is not None else 3

            # Valgrind's own --log-file FD is reported as an inherited non-std FD.
            # Ignore ONLY that exact log-file FD and fail on any other open FD.
            vg_log_real = os.path.realpath(vg_log)
            vg_log_abs = os.path.abspath(vg_log)
            ignored_vg_fds = 0
            fd_section = text[fm.end():]
            heap_pos = fd_section.find("HEAP SUMMARY:")
            if heap_pos != -1:
                fd_section = fd_section[:heap_pos]

            fd_matches = list(
                re.finditer(r"Open (?:file descriptor|AF_\S+ socket)\s+\d+:\s*(.*)", fd_section)
            )
            for idx, entry in enumerate(fd_matches):
                start = entry.end()
                end = fd_matches[idx + 1].start() if idx + 1 < len(fd_matches) else len(fd_section)
                detail = fd_section[start:end]
                target = entry.group(1).strip()
                is_vg_log = (
                    target in (vg_log, vg_log_abs, vg_log_real)
                    and "<inherited from parent>" in detail
                )
                if is_vg_log:
                    ignored_vg_fds += 1

            leaked_fds = open_fds - std_fds - ignored_vg_fds
            if leaked_fds > max_extra_fds:
                raise AssertionError(
                    f"Valgrind ({tool}) detected {leaked_fds} leaked file descriptor(s) for {label}: "
                    f"{open_fds} open ({std_fds} std, {ignored_vg_fds} vg-log) at exit:\n{text}"
                )

    return text


def main():
    parser = argparse.ArgumentParser(
        description="Run a command under mopher's hardened Valgrind profile and verify the log."
    )
    parser.add_argument(
        "--tool",
        choices=SUPPORTED_TOOLS,
        default="memcheck",
        help="Valgrind tool to run (default: memcheck)",
    )
    parser.add_argument(
        "--label",
        default=None,
        help="Human-readable label for log verification output",
    )
    parser.add_argument(
        "--no-fd-check",
        action="store_true",
        help="Disable open file descriptor leak check (memcheck only)",
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command to execute (prefix with --)",
    )
    args = parser.parse_args()

    target_cmd = args.command
    if target_cmd and target_cmd[0] == "--":
        target_cmd = target_cmd[1:]
    if not target_cmd:
        parser.error("No target command specified (use: valgrind_profile.py -- <cmd...>)")

    label = args.label or " ".join(target_cmd[:3])
    with tempfile.TemporaryDirectory(prefix="mopher_vg_") as tmpdir:
        vg_log = os.path.join(tmpdir, f"vg_{args.tool}.log")
        cmd = build_valgrind_cmd(vg_log, True, tool=args.tool) + target_cmd
        res = subprocess.run(cmd)
        if res.returncode != 0:
            if os.path.exists(vg_log):
                with open(vg_log, "r", errors="replace") as f:
                    sys.stderr.write(f"\n=== VALGRIND LOG ({args.tool}: {label}) ===\n")
                    sys.stderr.write(f.read())
            sys.exit(res.returncode)
        try:
            check_valgrind_log(
                vg_log,
                label,
                tool=args.tool,
                check_fds=(not args.no_fd_check),
            )
        except AssertionError as e:
            sys.stderr.write(f"{e}\n")
            sys.exit(99)
    print(f"[valgrind:{args.tool}] Clean (0 errors, 0 leaks, 0 leaked FDs) for {label}.", flush=True)


if __name__ == "__main__":
    main()
