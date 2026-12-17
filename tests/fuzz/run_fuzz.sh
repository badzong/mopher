#!/usr/bin/env bash
set -euo pipefail

# Build and run libFuzzer + ASan + UBSan harnesses against mopher's network-facing parsers.
# Usage: tests/fuzz/run_fuzz.sh [seconds_per_target]

FUZZ_SECONDS="${1:-15}"
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${TMPDIR:-/tmp}/mopher-fuzz"
mkdir -p "$OUT_DIR"

if ! command -v clang >/dev/null 2>&1; then
	echo "ERROR: clang is required for libFuzzer" >&2
	exit 1
fi

if [ ! -f "$ROOT_DIR/config.h" ]; then
	echo "ERROR: run ./configure first so config.h exists" >&2
	exit 1
fi

COMMON_FLAGS=(
	-g -O1
	-fsanitize=fuzzer,address,undefined
	-fno-omit-frame-pointer
	-fno-sanitize-recover=all
	-Wall
	-I"$ROOT_DIR"
	-I"$ROOT_DIR/src/include"
)

echo "=== Building fuzz_smtp_cmd ==="
clang "${COMMON_FLAGS[@]}" \
	"$ROOT_DIR/tests/fuzz/fuzz_smtp_cmd.c" \
	"$ROOT_DIR/tests/fuzz/fuzz_stubs.c" \
	"$ROOT_DIR/src/smtp_proto.c" \
	"$ROOT_DIR/src/util.c" \
	-o "$OUT_DIR/fuzz_smtp_cmd"

echo "=== Building fuzz_smtp_data ==="
clang "${COMMON_FLAGS[@]}" \
	"$ROOT_DIR/tests/fuzz/fuzz_smtp_data.c" \
	"$ROOT_DIR/tests/fuzz/fuzz_stubs.c" \
	"$ROOT_DIR/src/smtp_proto.c" \
	"$ROOT_DIR/src/msgbuf.c" \
	"$ROOT_DIR/src/util.c" \
	-o "$OUT_DIR/fuzz_smtp_data"

echo "=== Building fuzz_auth ==="
clang "${COMMON_FLAGS[@]}" \
	"$ROOT_DIR/tests/fuzz/fuzz_auth.c" \
	"$ROOT_DIR/tests/fuzz/fuzz_stubs.c" \
	"$ROOT_DIR/src/auth_dns.c" \
	"$ROOT_DIR/src/auth_spf.c" \
	"$ROOT_DIR/src/auth_dkim.c" \
	"$ROOT_DIR/src/auth_dmarc.c" \
	"$ROOT_DIR/src/auth_arc.c" \
	"$ROOT_DIR/src/util.c" \
	-lssl -lcrypto -lidn2 -lresolv -lpthread \
	-o "$OUT_DIR/fuzz_auth"

echo "=== Building fuzz_rspamd_json ==="
clang "${COMMON_FLAGS[@]}" \
	"$ROOT_DIR/tests/fuzz/fuzz_rspamd_json.c" \
	-o "$OUT_DIR/fuzz_rspamd_json"

# Seed corpora
for t in smtp_cmd smtp_data auth rspamd_json; do
	mkdir -p "$OUT_DIR/corpus_$t"
done

printf 'EHLO mail.example.org\r\n' > "$OUT_DIR/corpus_smtp_cmd/ehlo"
printf 'MAIL FROM:<alice@example.org> SIZE=1234 BODY=8BITMIME\r\n' > "$OUT_DIR/corpus_smtp_cmd/mail"
printf 'RCPT TO:<bob@example.net> NOTIFY=FAILURE\r\n' > "$OUT_DIR/corpus_smtp_cmd/rcpt"
printf 'STARTTLS\r\n' > "$OUT_DIR/corpus_smtp_cmd/starttls"

printf 'From: Alice <alice@example.org>\r\nSubject: Hello\r\n folded\r\n\r\nBody line\r\n..dot\r\n.\r\n' \
	> "$OUT_DIR/corpus_smtp_data/basic"

printf 'DKIM-Signature: v=1; a=rsa-sha256; d=example.test; s=sel; h=from:subject; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\nFrom: user@example.test\r\nSubject: test\r\n\r\n' \
	> "$OUT_DIR/corpus_auth/dkim"
printf 'v=spf1 ip4:198.51.100.0/24 ~all' > "$OUT_DIR/corpus_auth/spf"
printf 'v=DMARC1; p=reject; sp=quarantine; adkim=s; aspf=r; pct=100' > "$OUT_DIR/corpus_auth/dmarc"

printf 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"score":6.5,"required_score":15.0,"action":"add header","symbols":{"BAYES_SPAM":{"score":5.1},"DKIM_SIGNED":{"score":0.0}}}' \
	> "$OUT_DIR/corpus_rspamd_json/basic"
printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2d\r\n{"score":0.1,"action":"no action","symbols":{}}\r\n0\r\n\r\n' \
	> "$OUT_DIR/corpus_rspamd_json/chunked"

for target in smtp_cmd smtp_data auth rspamd_json; do
	echo ""
	echo "=== Fuzzing fuzz_${target} for ${FUZZ_SECONDS}s ==="
	"$OUT_DIR/fuzz_${target}" \
		-max_total_time="$FUZZ_SECONDS" \
		-print_final_stats=1 \
		"$OUT_DIR/corpus_${target}"
done

echo ""
echo "=== ALL FUZZ TARGETS PASSED WITH 0 CRASHES / 0 ASAN / 0 UBSAN ERRORS ==="
