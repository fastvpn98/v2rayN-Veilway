#!/usr/bin/env bash
set -euo pipefail

# Reproducible cross-compile script for Windows x64 v2rayN-Veilway v1.2
# Prerequisites on Ubuntu 24.04:
#   - Rust toolchain + target x86_64-pc-windows-gnu
#   - mingw-w64 (x86_64-w64-mingw32-gcc, x86_64-w64-mingw32-g++, x86_64-w64-mingw32-strip)
#   - cmake, nasm, golang, .NET 10 SDK

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VEILWAY_SRC="${VEILWAY_SRC:-/home/antigravity/veilway-src}"
V2RAYN_SRC="${V2RAYN_SRC:-/home/antigravity/v2rayN-src/v2rayN}"
OUT_DIR="${OUT_DIR:-./dist-win-x64}"

echo "[1/3] Building static zero-DLL veilway-core.exe (x86_64-pc-windows-gnu)..."
chmod +x "${SCRIPT_DIR}/mingw-static-linker.sh"
(
  cd "${VEILWAY_SRC}"
  CMAKE_TOOLCHAIN_FILE_x86_64_pc_windows_gnu="${SCRIPT_DIR}/win64-boring.cmake" \
  CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="${SCRIPT_DIR}/mingw-static-linker.sh" \
  cargo build --release --target x86_64-pc-windows-gnu -p veilway-v2rayn-core
)

echo "[2/3] Publishing v2rayN.Desktop (win-x64 self-contained single-file)..."
(
  cd "${V2RAYN_SRC}"
  dotnet publish v2rayN.Desktop/v2rayN.Desktop.csproj \
    -c Release -r win-x64 --self-contained true \
    -p:PublishSingleFile=true \
    -p:IncludeNativeLibrariesForSelfExtract=true \
    -p:DebugType=None -p:DebugSymbols=false \
    -o "${OUT_DIR}"
)

echo "[3/3] Staging stripped veilway-core.exe..."
mkdir -p "${OUT_DIR}/bin/veilway"
cp "${VEILWAY_SRC}/target/x86_64-pc-windows-gnu/release/veilway-core.exe" "${OUT_DIR}/bin/veilway/veilway-core.exe"
x86_64-w64-mingw32-strip --strip-unneeded "${OUT_DIR}/bin/veilway/veilway-core.exe"
echo "Done! Output in ${OUT_DIR}"
