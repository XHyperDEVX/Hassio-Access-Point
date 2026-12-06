# Hass.io Access Point
Use your hass.io host as a WiFi access point - perfect for off-grid and security focused installations.

## Main features
- Create a WiFi access point with built-in (Raspberry Pi) or external WiFi (USB) cards (using hostapd)
- Hidden or visible SSIDs
- DHCP server (Optional. Uses dnsmasq)
- MAC address filtering (allow/deny)
- Internet routing for clients (Optional)
- Per-client domain/IP exceptions while general Internet access is disabled (Optional)


## Installation

Please add
`https://github.com/ex-ml/hassio-access-point` to your hass.io addon repositories list. If you're not sure how, see [instructions](https://www.home-assistant.io/hassio/installing_third_party_addons/) on the Home Assistant website.

## Config

### Options
- **ssid** (**required**): The name of your access point
- **wpa_passphrase** (**required**): The passkey for your access point
- **channel** (**required**): The WiFi channel to use
- **address** (**required**): The address of your hass.io WiFi card/network
- **netmask** (**required**): Subnet mask of the network
- **broadcast** (**required**): Broadcast address of the network
- **interface** (_optional_): Which wlan card to use. Default: wlan0
- **hide_ssid** (_optional_): Whether SSID is visible or hidden. 0 = visible, 1 = hidden. Defaults to visible
- **dhcp** (_optional_): Enable or disable DHCP server. 0 = disable, 1 = enable. Defaults to disabled
- **dhcp_start_addr** (_optional_): Start address for DHCP range. Required if DHCP enabled
- **dhcp_end_addr** (_optional_): End address for DHCP range. Required if DHCP enabled
- **allow_mac_addresses** (_optional_): List of MAC addresses to allow. Note: if using allow, blocks everything not in list
- **deny_mac_addresses** (_optional_): List of MAC addresses to block. Note: if using deny, allows everything not in list
- **debug** (_optional_): Set logging level. 0 = basic output, 1 = show addon detail, 2 = same as 1 plus run hostapd in debug mode
- **ht_capab** (_optional_): Set WiFi adapter's HT capabilities. Defaults to `[HT40][SHORT-GI-20][DSSS_CCK-40]`
- **hostapd_config_override** (_optional_): List of hostapd config options to add to hostapd.conf (can be used to override existing options)
- **client_internet_access** (_optional_): Provide internet access for clients. 1 = enable
- **client_domain_access** (_optional_): List of `client_ip` / `domains` entries. Allows selected devices to reach the public IPv4 addresses of exact hostnames, only with `client_internet_access: false`. Default: `[]` (previous behavior). See below for configuration and important limitations.
- **client_dns_override** (_optional_): Specify IPv4 DNS servers for clients. Automatic assignment requires DHCP. Also used for domain-exception lookups and DNS forwarding when `client_domain_access` is active, even without DHCP. Note: Add-on will try to use DNS servers of the parent host by default.
- **dnsmasq_config_override** (_optional_): List of dnsmasq config options to add to dnsmasq.conf (can be used to override existing options, as well as reserving IPs, e.g. `dhcp-host=12:34:56:78:90:AB,192.168.99.123`)

Note: use either allow or deny lists for MAC filtering. If using allow, deny will be ignored.

### Example configuration

```
    "ssid": "AP-NAME",
    "wpa_passphrase": "AP-PASSWORD",
    "channel": "6",
    "address": "192.168.10.1",
    "netmask": "255.255.255.0",
    "broadcast": "192.168.10.255",
    "interface": "wlan0",
    "hide_ssid": "1",
    "dhcp": "1",
    "dhcp_start_addr": "192.168.10.10",
    "dhcp_end_addr": "192.168.10.20",
    "allow_mac_addresses": [],
    "deny_mac_addresses": ['ab:cd:ef:fe:dc:ba'],
    "debug": "0",
    "hostapd_config_override": [],
    "client_internet_access": '1',
    "client_dns_override": ['1.1.1.1', '8.8.8.8']
```

### Per-client domain exceptions

Add these options to your existing configuration (Home Assistant's YAML editor can be used for the nested list):

```yaml
client_internet_access: false
client_domain_access:
  - client_ip: 192.168.99.10
    domains:
      - api.example.com
      - updates.example.com
  - client_ip: 192.168.99.11
    domains:
      - service.example.org
client_dns_override:
  - 1.1.1.1
  - 9.9.9.9
```

Replace the example hostnames with the actual endpoints your devices need. Use client addresses within your configured AP subnet. Use **fixed IPv4 addresses**, either configured on the devices or reserved using the existing DHCP override, for example:

```yaml
dhcp: true
dnsmasq_config_override:
  - dhcp-host=12:34:56:78:90:AB,192.168.99.10
```

Restart the add-on after changing the options. With `client_internet_access: true`, the exception list is ignored. An empty/missing list leaves the original routing behavior unchanged.

#### How it works

- This is a **destination-IP firewall**, not a DNS filter or DNS redirect. The add-on resolves each exact hostname independently against every configured DNS upstream, follows CNAME answers, and permits the resulting public IPv4 addresses only for the listed client IPs. All ports/protocols to those destination addresses are allowed.
- `client_dns_override` is preserved. The selected clients can query those servers on **UDP and TCP port 53**, including queries for names not in the allowlist. Without an override, the host's IPv4 DNS servers are used, falling back to the container resolver. Explicitly configuring reachable upstreams is recommended.
- DHCP remains optional and dnsmasq remains DHCP-only (`port=0`). With DHCP disabled, configure the device's address, gateway and DNS manually; list the same DNS servers in `client_dns_override` so the firewall and resolver use them too. These settings do not force or intercept DNS traffic.
- DNS refreshes are scheduled at half the TTL, with a 1–60 second interval; slow upstreams or many configured names can delay them. Each address expires at its DNS TTL, including shorter CNAME TTLs. Answers from all configured upstreams are combined. Old answers remain valid only until their own TTL expires. Startup may take a few seconds before the first addresses are admitted.
- Failed DNS lookups do not extend existing permissions. Kernel timeouts expire them even if the updater stops. Firewall errors abort startup; if the updater exits, the AP is stopped. Rules are replaced atomically and removed after the AP interface is down on shutdown.
- **Local services remain accessible:** services on the configured AP IPv4 address (`address`, e.g. `192.168.99.1`) do not need a domain exception. This includes ports published by Docker to a private backend, such as MQTT on `192.168.99.1:1887`. Because Docker changes the destination before the forwarding firewall, the guard checks the **original** AP destination, DNAT status and a private (RFC1918) translated destination, and permits the corresponding tracked replies. This local-service exception applies to all AP clients, not just devices with Internet exceptions. It does not open direct access to container IPs or other private networks; DNAT on other host addresses or to public backends is not exempted.
- While a non-empty exception list is active, other **forwarded** traffic from/to the AP is dropped, including existing connections and IPv6. Only the selected clients receive DNS/destination exceptions and scoped IPv4 NAT. This avoids bypassing the restriction through IPv6, another routed interface, or existing Docker/HA accept rules. Direct host traffic via INPUT remains unchanged.

#### Important limitations — not a domain-level security boundary

**A 100% domain-exact allowlist is not possible with an IP firewall and freely chosen DNS resolvers.** In particular:

- **Shared hosting/CDNs:** other hostnames on the same admitted IP are also reachable, as is direct access to that IP. HTTPS, QUIC, encrypted client hello and arbitrary non-web protocols do not reliably expose the intended hostname to this router.
- **Different DNS answers:** client caches, DNS load balancing, split DNS and EDNS Client Subnet can return addresses different from the add-on's answers, even with the same upstream. Such destinations stay blocked. Short/zero TTLs or DNS outages can interrupt existing sessions; zero-TTL answers are not admitted. There is no fallback to unrestricted access.
- **Exact names only:** no URLs, paths, wildcards or implicit subdomain grants. Include every required API, authentication, redirect, CDN and update hostname. IPv6-only services and private/local destination answers are not admitted. The latter also prevents a public hostname from granting access to private networks through DNS rebinding.
- **DNS transport:** the automatic DNS exception covers only ordinary TCP/UDP 53 to the configured upstreams. DoH/DoT endpoints need their own explicit domain exception; encrypted DNS answers cannot be observed by this add-on. Unrestricted DNS queries can be used for DNS tunneling, so this cannot simultaneously guarantee that a hostile device exchanges no other data.
- **Device identity:** IP reservations prevent accidental reassignment, not deliberate IP spoofing. This is not cryptographic device authentication. Do not share an allowed device IP with another client.
- **Scope:** this protects traffic routed through this AP, not access to local services/proxies on the HA host (including published ports to private backends), direct WiFi peer traffic, other gateways or custom bridge/flow-offload setups. Known incompatible hostapd overrides (bridging, additional BSS/interfaces, dynamic VLANs, WDS) are rejected when exceptions are active. Do not expose an unrestricted proxy/VPN on the HA host if the clients must not use it. Other host firewalls may still impose additional restrictions.

Strict per-domain isolation would require a controlled application proxy/client configuration (and, depending on the protocol, TLS inspection), which is deliberately outside this minimal routing extension.

### Tests

See [tests/README.md](tests/README.md) for unit tests, an isolated network-namespace integration test and the Home Assistant acceptance checklist. Kernel-level networking tests must run on Linux with the required privileges; unit tests alone cannot validate host networking.

### Device & OS compatibility

New releases will always be tested on the latest Home Assistant OS using Raspberry Pi 3B+ and Pi 4, but existing versions won't be proactively tested when new Home Assistant OS/Supervisor versions are released. If a new HAOS/Supervisor version breaks something, please raise an issue.

This add-on should work with 32 & 64 bit HAOS, and has also been tested on Debian 10 with Home Assistant Supervised.
