# Getting started

## Quick start

```sh
git clone https://github.com/basecompute/sfd && cd sfd
./install.sh --demo
```

The script builds the dashboard and the daemon, installs `sfd` to `~/.local/bin`, and
starts a loopback-only demo with sample data. It prints the dashboard address
(`http://127.0.0.1:8081`), the user (`admin`) and a generated password. Open the address in
a browser and sign in.

Supported platforms: Linux and macOS.

## Requirements

- Rust (see `rust-toolchain.toml`).
- Node 22 or later. The script enables pnpm through corepack if it is missing.
- `nats-server` 2.14 or later on the `PATH`, for a production configuration.

## Install without the demo

```sh
./install.sh                     # installs to ~/.local/bin
PREFIX=/usr/local ./install.sh   # or another prefix
```

The packs and an example configuration are installed to `<prefix>/share/sfd`. Add
`<prefix>/bin` to your `PATH` if the script says so.

To build by hand instead, build the dashboard first (the daemon embeds `web/dist` at
compile time):

```sh
(cd web && pnpm install && pnpm build)
cargo build --release -p sfd-daemon      # -> target/release/sfd
```

## Run the demo later

```sh
sfd demo --data-dir ./sfd-demo --packs-dir ~/.local/share/sfd/packs
```

Options: `--port N`, `--data-dir D`, `--packs-dir P`, `--superfluid` (use a local Superfluid
model server). The administrator's password is read from `SFD_DEMO_ADMIN_PASSWORD` or from
standard input.

## First real configuration

1. Copy the example and edit it. Every line marked `CHOOSE` is a decision you must make
   (tenant, allowed host names, retention, quotas, output, packs).

   ```sh
   cp deploy/config/sfd.production.example.yaml /etc/sfd/sfd.yaml
   ```

2. Provide a TLS certificate and key for the dashboard name (`web.tls`), and one file per
   secret in the secrets directory, named after its `secret://` reference.
   [`deploy/README.md`](../deploy/README.md) section 2 shows the commands and file modes.

3. Check the file. Exit code 0 means valid, 3 means invalid. The command prints what the
   configuration activates, every warning, and any secret grant that is still missing.

   ```sh
   sfd config check --config /etc/sfd/sfd.yaml --file --offline
   sfd packs check  --config /etc/sfd/sfd.yaml
   ```

4. Run it.

   ```sh
   sfd run --config /etc/sfd/sfd.yaml
   ```

A container image (Docker Compose) and a systemd unit are in `deploy/`. Both need the
configuration, certificate and secrets above before the first start; see
[`deploy/README.md`](../deploy/README.md).

## First administrator

While no user exists, every listener requires a one-time setup token. At first start the
daemon writes it to `setup-token` in the data directory (mode 0600) and prints only the
file's path, never the token. It is valid for `web.setup_token_ttl` (24h); after that,
restart the daemon to get a new one.

```sh
sudo -u sfd sfd users setup-token --config /etc/sfd/sfd.yaml
```

Open the dashboard and complete the setup form with a user name, a password and the token.

Alternatively, create the administrator before the first start. The password comes from a
no-echo prompt or one line of standard input, never from arguments:

```sh
sudo -u sfd sfd users create-admin --config /etc/sfd/sfd.yaml --username admin
```

## Where the dashboard is

The API and the dashboard share one listener, `web.listen`. With the production example
that is `https://<a name in web.allowed_hosts>:8443/`. A request whose `Host` header is not
an allowed name is answered with 421. Any listen address beyond loopback requires TLS.

## Next steps

- Issue a token for each sender and for your monitoring system:

  ```sh
  sfd tokens create --config /etc/sfd/sfd.yaml --name shipper-1 --scope ingest --source app-events
  sfd tokens create --config /etc/sfd/sfd.yaml --name prometheus --scope metrics
  ```

- Test an output: `sfd outputs test findings-webhook --config /etc/sfd/sfd.yaml`.
- Connect your telemetry: [Integrations](integrations.md).
- Add a local model: [Investigations](investigations.md).
- Before production: "Hardening" in [`deploy/README.md`](../deploy/README.md).
