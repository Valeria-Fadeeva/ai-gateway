#!/usr/bin/env bash
set -euo pipefail

# Скрипт инициализации Cargo Workspace для ai-gateway (Edition 2024, AGPL-3.0-or-later)
# Строго соблюдает инвариант: ни одной версии крейта не вписывается вручную,
# все зависимости устанавливаются только через CLI `cargo add`.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

mkdir -p crates/ai-gateway/src
mkdir -p crates/ai-wake-proxy/src
mkdir -p db

cat > Cargo.toml <<'EOF'
[workspace]
resolver = "3"
members = [
    "crates/ai-gateway",
    "crates/ai-wake-proxy",
]

[workspace.package]
version = "0.1.0"
edition = "2024"
license = "AGPL-3.0-or-later"
authors = ["Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>"]

[workspace.lints.rust]
unsafe_code = "forbid"
unreachable_pub = "warn"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
EOF

create_crate_manifest() {
    local crate_name="$1"
    local has_lib="$2"
    local crate_dir="crates/${crate_name}"

    cat > "${crate_dir}/Cargo.toml" <<EOF
[package]
name = "${crate_name}"
version.workspace = true
edition.workspace = true
license.workspace = true
authors.workspace = true

[lints]
workspace = true
EOF

    if [ "$has_lib" = "true" ] && [ ! -f "${crate_dir}/src/lib.rs" ]; then
        cat > "${crate_dir}/src/lib.rs" <<EOF
//! ${crate_name} library crate
EOF
    fi

    if [ ! -f "${crate_dir}/src/main.rs" ]; then
        cat > "${crate_dir}/src/main.rs" <<EOF
fn main() {
    println!("${crate_name} initialized");
}
EOF
    fi
}

create_crate_manifest "ai-gateway" "true"
create_crate_manifest "ai-wake-proxy" "false"

# 1. Зависимости ai-gateway
cargo add -p ai-gateway tokio --features full
cargo add -p ai-gateway axum --features json
cargo add -p ai-gateway axum-core
cargo add -p ai-gateway reqwest --no-default-features --features json,stream
cargo add -p ai-gateway sqlx --features runtime-tokio,sqlite
cargo add -p ai-gateway serde --features derive
cargo add -p ai-gateway serde_json
cargo add -p ai-gateway toml
cargo add -p ai-gateway zbus --no-default-features --features tokio
cargo add -p ai-gateway futures-util
cargo add -p ai-gateway chrono --features clock
cargo add -p ai-gateway uuid --features v4
cargo add -p ai-gateway clap --features derive
cargo add -p ai-gateway unicode-normalization
cargo add -p ai-gateway tracing
cargo add -p ai-gateway tracing-subscriber --features env-filter,fmt

# 2. Зависимости ai-wake-proxy (минимальный набор без тяжёлых крейтов)
cargo add -p ai-wake-proxy tokio --features rt-multi-thread,macros,net,io-util,time,sync
cargo add -p ai-wake-proxy serde --features derive
cargo add -p ai-wake-proxy toml

cargo check --workspace
echo "Workspace ai-gateway успешно инициализирован и проверен!"
