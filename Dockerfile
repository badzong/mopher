FROM debian:bookworm-slim AS deps

RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf \
    automake \
    bison \
    build-essential \
    ca-certificates \
    flex \
    libdb-dev \
    libgeoip-dev \
    libidn-dev \
    libmariadb-dev \
    libmariadb-dev-compat \
    libmilter-dev \
    libmongoc-dev \
    libpq-dev \
    libspf2-dev \
    libsqlite3-dev \
    pkg-config \
    python3 \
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

CMD ["/bin/sh", "-c", "/usr/sbin/mopherd -T"]
