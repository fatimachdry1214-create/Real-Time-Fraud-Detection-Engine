
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    pkg-config \
    libmariadb-dev \
    libssl-dev \
    libpthread-stubs0-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY . .

# Verify TiDB CA certificate exists
RUN test -f /app/database/isrgrootx1.pem

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release

RUN cmake --build build -j2

EXPOSE 8080

CMD ["./build/onebankshield"]
