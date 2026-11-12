FROM ubuntu:22.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev cmake make gnu-efi binutils && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY CMakeLists.txt .
COPY src/ src/
RUN mkdir out && cd out && cmake .. && make -j$(nproc) && \
    cp hwid.efi /build/hwid.efi
