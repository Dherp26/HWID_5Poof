FROM ubuntu:22.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev cmake make gnu-efi binutils \
    gcc-mingw-w64-x86-64 && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY CMakeLists.txt .
COPY src/ src/
RUN mkdir out && cd out && cmake .. && make -j$(nproc) && \
    cp hwid_rt.efi /build/hwid_rt.efi && \
    cp loader.efi /build/loader.efi && \
    cp hwid.efi /build/hwid.efi && \
    x86_64-w64-mingw32-gcc -shared -nostdlib -nodefaultlibs \
      -e _DllMainCRTStartup -o /build/mcupdate_GenuineIntel.dll \
      -Wl,--subsystem,native \
      ../src/mcupdate.c && \
    cp /build/mcupdate_GenuineIntel.dll /build/mcupdate_AuthenticAMD.dll
