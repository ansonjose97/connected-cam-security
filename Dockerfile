FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install build dependencies
RUN apt-get update -qq && apt-get install -y \
    cmake \
    gcc \
    pkg-config \
    libsodium-dev \
    libssl-dev \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY firmware/ ./firmware/

# Build
RUN cmake -B firmware/build -S firmware -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    && cmake --build firmware/build --parallel $(nproc)

CMD ["./firmware/build/cam_security"]
