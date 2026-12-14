#!/usr/bin/env bash
# Builds Superfluid Defence from this checkout and installs the `sfd` binary.
#   ./install.sh           build and install to ~/.local/bin (override with PREFIX=/usr/local)
#   ./install.sh --demo    also start a local demo with sample data
set -euo pipefail

cd "$(dirname "$0")"
PREFIX="${PREFIX:-$HOME/.local}"
DEMO=0
[ "${1:-}" = "--demo" ] && DEMO=1

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "error: $1 is required. $2" >&2; exit 1; }
}

need cargo "Install Rust from https://rustup.rs"
need node "Install Node.js 22 or later from https://nodejs.org"
if ! command -v pnpm >/dev/null 2>&1; then
  need corepack "Install pnpm from https://pnpm.io/installation"
  corepack enable pnpm
fi

echo "==> Building the dashboard"
(cd web && pnpm install --frozen-lockfile && pnpm build)

echo "==> Building the daemon"
cargo build --release -p sfd-daemon

mkdir -p "$PREFIX/bin" "$PREFIX/share/sfd"
install -m 0755 target/release/sfd "$PREFIX/bin/sfd"
rm -rf "$PREFIX/share/sfd/packs"
cp -R packs "$PREFIX/share/sfd/packs"
cp deploy/config/sfd.production.example.yaml "$PREFIX/share/sfd/sfd.example.yaml"

echo
echo "Installed $PREFIX/bin/sfd ($("$PREFIX/bin/sfd" --version))"
echo "Packs and an example configuration are in $PREFIX/share/sfd"
case ":$PATH:" in *":$PREFIX/bin:"*) ;; *) echo "Add $PREFIX/bin to your PATH." ;; esac
command -v nats-server >/dev/null 2>&1 ||
  echo "Note: install nats-server (https://nats.io) before running a production configuration."

if [ "$DEMO" = 1 ]; then
  DATA="${SFD_DEMO_DATA:-$HOME/.local/state/sfd-demo}"
  mkdir -p "$DATA"
  export SFD_DEMO_ADMIN_PASSWORD="${SFD_DEMO_ADMIN_PASSWORD:-$(LC_ALL=C tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 20)}"
  echo
  echo "Starting the demo at http://127.0.0.1:8081"
  echo "  user: admin   password: $SFD_DEMO_ADMIN_PASSWORD"
  exec "$PREFIX/bin/sfd" demo --data-dir "$DATA" --packs-dir "$PREFIX/share/sfd/packs"
else
  echo
  echo "Try it:  $PREFIX/bin/sfd demo --data-dir ./sfd-demo --packs-dir $PREFIX/share/sfd/packs"
fi
