# DDRS - A dynamic DNS client written in Rust 🦀

## Features
* IP lookups via HTTP(S) endpoints or local network interfaces
* HTTP lookup quorum support before DNS provider updates
* Support for multiple DNS providers
* Support for multiple domains and subdomains
* Support for IPv4, IPv6, or dual-stack updates
* File-based cache of last-known IP state

## Supported DNS Providers
- [x] [Cloudflare](https://www.cloudflare.com)
- [x] [Porkbun](https://porkbun.com)
- [x] [Duck DNS](https://duckdns.org)
- [ ] [NameCheap](https://www.namecheap.com)
- [ ] [Gandi](https://www.gandi.net)
- [ ] [DigitalOcean](https://www.digitalocean.com)
- [ ] [Hetzner](https://www.hetzner.com)
- [ ] [deSEC](https://desec.io)
- [ ] [Hurricane Electric](https://www.hurricane.electric)

## Config
The configuration file is in [TOML](https://toml.io/en/) format. The default location for the configuration file is `/etc/ddrs/config.toml`. A custom location can be specified with the `--config` flag.

### Config Structure
* `versions` - IP version to fetch and update
* `interval` - Interval to run the update loop (default: `60s`)
* `timeout` - Total request timeout for HTTP requests (default: `10s`)
* `connect_timeout` - Connect timeout for HTTP requests (default: `5s`)
* `cache_path` - Path to the directory containing the last-known IP cache and `ddrs.lock` advisory lock file (default: `/var/cache/ddrs`)
* `retries` - Number of retries for IP lookup and provider requests (default: `1`)
* `dry_run` - Fetch the IP address but do not update the DNS records
* `http_lookup_quorum` - Number of matching HTTP lookup responses required before accepting an IP address; must be at least a majority of the selected lookup URLs and no greater than the URL count (default: `2`)
* `http_ipv4` - A list of HTTP(S) URLs to use for IPv4 lookups
* `http_ipv6` - A list of HTTP(S) URLs to use for IPv6 lookups
* `source` - The source to use for IP lookups
  * `type` - The source type. Must `http` or `interface`
  * `name` - Only required for `interface` source type, (e.g. `eth0`, `wlan0`)

### Default Config

```toml
versions = ["v4"]

# versions = ["v4", "v6"]

interval = "60s"

timeout = "10s"

connect_timeout = "5s"

dry_run = false

retries = 1

http_lookup_quorum = 2

http_ipv4 = [
  "https://api.ipify.org",
  "https://ipv4.icanhazip.com",
  "https://4.ident.me",
]

http_ipv6 = [
  "https://api6.ipify.org",
  "https://ipv6.icanhazip.com",
  "https://6.ident.me",
]

[source]
type = "http"

# [source]
# type = "interface"
# name = "eth0"

[[providers]]
# Provider(s) configuration
```

## Provider Config

<details>
<summary>Cloudflare</summary>

### Cloudflare
* `type` - The provider type. Must be `cloudflare`
* `zone` - The zone root domain to update
* `api_token` - Cloudflare API token with the `Zone.DNS Edit` permission
* `api_url` - Optional API URL, default is `https://api.cloudflare.com/client/v4`
* `domains` - A list of domains to update
  * `name` - The full domain name to update (Required)
  * `ttl` - The TTL for the record, default is `1` (Auto)
  * `proxied` - Whether the record is proxied through Cloudflare, default is `false`
  * `comment` - A comment to add to the record, default is `Updated by DDRS @ <UTC timestamp>`

```toml
[[providers]]
type = "cloudflare"
zone = "domain.com"
api_token = "TOKEN"

[[providers.domains]]
name = "domain.com"
ttl = 1
proxied = false
comment = "Root domain"

[[providers.domains]]
name = "*.domain.com"
ttl = 1
proxied = false
comment = "Wildcard subdomain"

[[providers.domains]]
name = "sub.domain.com"
ttl = 1
proxied = false
comment = "Subdomain"
```
</details>

<details>
<summary>Porkbun</summary>

### Porkbun
* `type` - The provider type. Must be `porkbun`
* `api_key` - Porkbun API key
* `secret_api_key` - Porkbun secret API key
* `api_url` - Optional API URL, default is `https://api.porkbun.com/api/json/v3`
* `domains` - A list of domains to update
  * `name` - The root domain name to update (Required)
  * `subdomain` - The subdomain to update (Optional)
  * `ttl` - The TTL for the record, default is `600`
  * `notes` - A note to add to the record, default is `Updated by DDRS @ <UTC timestamp>`

```toml
[[providers]]
type = "porkbun"
api_key = "API_KEY"
secret_api_key = "SECRET_API_KEY"

[[providers.domains]]
name = "domain.com"
notes = "Root domain"

[[providers.domains]]
name = "domain.com"
subdomain = "*"
notes = "Wildcard subdomain"

[[providers.domains]]
name = "domain.com"
subdomain = "sub"
notes = "Subdomain"
```
</details>

<details>
<summary>Duck DNS</summary>

### Duck DNS
* `type` - The provider type. Must be `duckdns`
* `token` - Duck DNS account token
* `api_url` - Optional API URL, default is `https://www.duckdns.org`
* `domains` - A list of Duck DNS subnames to update, without `.duckdns.org`

```toml
[[providers]]
type = "duckdns"
token = "TOKEN"
domains = ["domain", "other-domain"]
```
</details>

## Deployment
* Logging can be configured with the [RUST_LOG](https://docs.rs/env_logger/latest/env_logger/#enabling-logging) environment variable. By default, the log level is set to `info`. For more verbose logging, set the environment variable to `RUST_LOG=ddrs=debug`.

### Docker Compose
* Create configuration file `config.toml`
* Create a `docker-compose.yml` file
* Run `docker-compose up -d`

```yaml
services:
  ddrs:
    image: ghcr.io/jakewmeyer/ddrs:latest
    container_name: ddrs
    restart: unless-stopped
    network_mode: "host"
    volumes:
      - ./config.toml:/etc/ddrs/config.toml
      - ./cache:/var/cache/ddrs
```

### Systemd
* Save the binary to `/usr/local/bin/ddrs`
* Create the ddrs user: `sudo useradd --system --no-create-home --shell /bin/false ddrs`
* Save the configuration file to `/etc/ddrs/config.toml` owned by the `ddrs` user
* Create a systemd service file at `/etc/systemd/system/ddrs.service`
* Ensure the `ddrs` user can read the system CA bundle/certificate directory used by your distribution
* Reload systemd with `sudo systemctl daemon-reload`
* Start the service with `sudo systemctl start ddrs`
* Enable the service with `sudo systemctl enable ddrs`

```ini
# Systemd service file

[Unit]
Description=Dynamic DNS Rust Service (DDRS)
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=simple
User=ddrs
Group=ddrs
ExecStart=/usr/local/bin/ddrs
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal

# Cache directory
CacheDirectory=ddrs
CacheDirectoryMode=0750

# Hardening
ProtectSystem=strict
ReadWritePaths=/var/cache/ddrs
PrivateDevices=true
PrivateTmp=true
NoNewPrivileges=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
```
