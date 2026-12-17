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

ARG CFLAGS="-g -O2 -DDEBUG"
ENV CFLAGS="${CFLAGS}"

WORKDIR /src
COPY . /src

RUN make distclean >/dev/null 2>&1 || true \
    && make configure \
    && ./configure --prefix=/usr --sysconfdir=/etc \
    && make build \
    && make install

FROM build AS test

RUN cp /etc/mopher/mopherd.conf.example /etc/mopher/mopherd.conf

CMD ["/bin/sh", "-c", "set -e && /usr/sbin/mopherd -T hash.c ht.c ll.c sht.c var.c util.c vp.c msgmod.c msgbuf.c smtp_proto.c tls.c proxy.c regdom.c auth.c exp.c sql.c base64.c blob.c sock.c watchdog.c memdb.c bdb.c sqlite3.c && python3 /src/tests/integration_test.py --valgrind && python3 /src/tests/e2e_proxy_test.py --valgrind"]
