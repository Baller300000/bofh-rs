$ErrorActionPreference = "Stop"

$env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\mingw64\bin;$env:PATH"

rustup target add x86_64-unknown-linux-musl
rustup target add aarch64-unknown-linux-musl
rustup target add x86_64-pc-windows-gnu

cargo build --release --target x86_64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
cargo build --release --target x86_64-pc-windows-gnu

New-Item -ItemType Directory -Force -Path ".\dist" | Out-Null
Copy-Item ".\target\x86_64-unknown-linux-musl\release\bofh-api" ".\dist\bofh-api-linux-amd64" -Force
Copy-Item ".\target\aarch64-unknown-linux-musl\release\bofh-api" ".\dist\bofh-api-linux-arm64" -Force
Copy-Item ".\target\x86_64-pc-windows-gnu\release\bofh-api.exe" ".\dist\bofh-api-windows-amd64.exe" -Force
