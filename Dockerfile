FROM debian:bookworm-slim AS deps

RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf \
    automake \
    bison \
    build-essential \
    ca-certificates \
    dnsmasq-base \
    flex \
    libdb-dev \
    libidn2-dev \
    libmariadb-dev \
    libmariadb-dev-compat \
    libmaxminddb-dev \
    libmongoc-dev \
    libpq-dev \
    libsqlite3-dev \
    libssl-dev \
    pkg-config \
    python3 \
    valgrind \
    && rm -rf /var/lib/apt/lists/*

FROM deps AS build

ARG CFLAGS="-g -O2 -DDEBUG -fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=3 -Wformat -Wformat-security -Werror=format-security -Wstringop-overflow=4 -Warray-bounds=2 -Wshift-overflow=2"
ARG LDFLAGS="-Wl,-z,relro,-z,now -Wl,-z,noexecstack"
ENV CFLAGS="${CFLAGS}"
ENV LDFLAGS="${LDFLAGS}"

WORKDIR /src
COPY . /src

RUN make distclean >/dev/null 2>&1 || true \
    && make configure \
    && ./configure --prefix=/usr --sysconfdir=/etc \
    && make build \
    && make install

# Optional ASan + UBSan security profile (catches stack/global overflows,
# stack-use-after-return, and undefined behavior / integer overflows that
# Valgrind Memcheck cannot observe).
# Build & run:
#   docker build --target sanitizer -t mopher:sanitizer .
#   docker run --rm mopher:sanitizer
FROM deps AS sanitizer

ARG SANITIZER_CFLAGS="-g -O1 -DDEBUG -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -Wformat -Wformat-security -Werror=format-security"
ARG SANITIZER_LDFLAGS="-fsanitize=address,undefined -Wl,-z,relro,-z,now -Wl,-z,noexecstack"
ENV CFLAGS="${SANITIZER_CFLAGS}"
ENV LDFLAGS="${SANITIZER_LDFLAGS}"
ENV ASAN_OPTIONS="detect_leaks=1:strict_string_checks=1:detect_stack_use_after_return=1:check_initialization_order=1:strict_init_order=1:abort_on_error=1"
ENV UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

WORKDIR /src
COPY . /src

RUN make distclean >/dev/null 2>&1 || true \
    && make configure \
    && ./configure --prefix=/usr --sysconfdir=/etc \
    && make build \
    && make install \
    && cp /etc/mopher/mopherd.conf.example /etc/mopher/mopherd.conf

CMD ["/bin/sh", "-c", "set -e && /usr/sbin/mopherd -T hash.c ht.c ll.c sht.c var.c util.c vp.c msgmod.c msgbuf.c smtp_proto.c tls.c proxy.c regdom.c auth.c exp.c sql.c base64.c blob.c sock.c watchdog.c memdb.c bdb.c sqlite3.c && python3 /src/tests/integration_test.py && python3 /src/tests/e2e_proxy_test.py"]

FROM build AS test

RUN cp /etc/mopher/mopherd.conf.example /etc/mopher/mopherd.conf

CMD ["/bin/sh", "-c", "set -e && UNIT_TESTS='hash.c ht.c ll.c sht.c var.c util.c vp.c msgmod.c msgbuf.c smtp_proto.c tls.c proxy.c regdom.c auth.c exp.c sql.c base64.c blob.c sock.c watchdog.c memdb.c bdb.c sqlite3.c' && HELGRIND_UNIT_TESTS='hash.c ht.c ll.c sht.c var.c util.c vp.c msgmod.c msgbuf.c smtp_proto.c proxy.c exp.c base64.c blob.c' && /usr/sbin/mopherd -T $UNIT_TESTS && MOPHER_TEST_THREADS=4 python3 /src/tests/valgrind_profile.py --label 'mopherd -T' -- /usr/sbin/mopherd -T $UNIT_TESTS && MOPHER_TEST_THREADS=4 python3 /src/tests/valgrind_profile.py --tool helgrind --label 'mopherd -T (helgrind)' -- /usr/sbin/mopherd -T $HELGRIND_UNIT_TESTS && python3 /src/tests/integration_test.py --valgrind && python3 /src/tests/e2e_proxy_test.py --valgrind && python3 /src/tests/integration_test.py --valgrind --valgrind-tool=helgrind && python3 /src/tests/e2e_proxy_test.py --valgrind --valgrind-tool=helgrind TestTLSReload TestProxyCoreTwoSided.test_11_concurrent_two_sided_stress"]
