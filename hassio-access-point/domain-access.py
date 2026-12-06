#!/usr/bin/env python3
"""Optional, DNS-independent IPv4 destination exceptions for AP clients."""

import concurrent.futures
import ipaddress
import json
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import dns.resolver

TABLE = "hassio_ap_domains"
COMMENT = "ap-addon-domains"
OPTIONS = Path("/data/options.json")


def log(message):
    print(f"[domain-access] {message}", flush=True)


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True,
                          timeout=15, **kwargs).stdout


def nft(script):
    command(["nft", "-f", "-"], input=script)


def table_exists():
    tables = json.loads(command(["nft", "-j", "list", "tables"]))
    return any(item.get("table", {}).get("family") == "inet"
               and item["table"].get("name") == TABLE
               for item in tables["nftables"])


def remove_forward_rules():
    # Remove only our own rules, including rules for a previous AP interface.
    rules = command(["iptables-nft", "-w", "5", "-S", "FORWARD"])
    for line in rules.splitlines():
        args = shlex.split(line)
        if args[:2] != ["-A", "FORWARD"] or "--comment" not in args:
            continue
        if args[args.index("--comment") + 1] == COMMENT:
            command(["iptables-nft", "-w", "5", "-D", *args[1:]])


def cleanup():
    # Never remove the guard while our unconditional forwarding rules remain.
    remove_forward_rules()
    if table_exists():
        nft(f"delete table inet {TABLE}\n")


def domain_name(value):
    if not isinstance(value, str):
        raise ValueError("Each domain must be a hostname string")
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or "." not in name or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in name.split(".")
    ):
        raise ValueError(f"Invalid domain: {value!r}; use exact hostnames, not URLs or wildcards")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError(f"Expected a domain, not an IP address: {value!r}")


def read_settings(options):
    entries = options.get("client_domain_access", [])
    if options.get("client_internet_access") is not False or not entries:
        return None
    if not isinstance(entries, list):
        raise ValueError("client_domain_access must be a list")
    interface = options["interface"]
    if not isinstance(interface, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", interface):
        raise ValueError("Invalid AP interface name")
    for override in options.get("hostapd_config_override", []):
        for item in override.split():
            key, _, value = item.partition("=")
            if ((key == "interface" and value != interface)
                    or (key in ("bridge", "wds_bridge", "bss") and value)
                    or (key in ("dynamic_vlan", "wds_sta") and value != "0")):
                raise ValueError(f"Domain exceptions require a single routed AP; incompatible override: {item}")
    gateway = ipaddress.IPv4Address(options["address"])
    network = ipaddress.IPv4Network(f"{gateway}/{options['netmask']}", strict=False)
    clients = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Each domain exception needs client_ip and domains")
        client = ipaddress.IPv4Address(entry["client_ip"])
        if client not in network or client in (gateway, network.network_address, network.broadcast_address):
            raise ValueError(f"Client IP {client} must be a usable device address in {network}")
        domains = entry["domains"]
        if not isinstance(domains, list) or not domains:
            raise ValueError(f"Client {client} needs at least one domain")
        clients.setdefault(str(client), set()).update(domain_name(value) for value in domains)
    return interface, clients


def dns_servers(options):
    # Keep DHCP/DNS configuration untouched; query the same upstreams independently.
    servers = options.get("client_dns_override", [])
    if not servers:
        try:
            servers = command(["nmcli", "-g", "IP4.DNS", "device", "show"]).splitlines()
        except (OSError, subprocess.SubprocessError):
            servers = []
        servers = [value.strip() for value in servers if value.strip()]
    if not servers:
        servers = dns.resolver.Resolver().nameservers
    result = []
    for value in servers:
        address = ipaddress.ip_address(value)
        if address.version != 4:
            continue
        if address.is_unspecified or address.is_multicast:
            raise ValueError(f"Invalid IPv4 DNS server: {value}")
        if str(address) not in result:
            result.append(str(address))
    if not result:
        raise ValueError("No IPv4 DNS servers found; configure client_dns_override")
    return result


def firewall(interface, clients, servers, gateway):
    gateway = str(ipaddress.IPv4Address(gateway))
    private_backends = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"
    # Docker DNAT runs before FORWARD: published host ports now target a
    # container IP. Preserve access only when the ORIGINAL target was the AP
    # address and the translated backend is private, not for arbitrary LAN
    # destinations or DNAT to the Internet. Apply this to all AP clients, like
    # direct host access via INPUT; Internet grants remain client-specific.
    # An earlier nft hook drops disallowed traffic even if Docker/HA already
    # accepts established connections. IPv6 has no exception and is dropped.
    # The conntrack original tuple also admits related ICMP errors (e.g. PMTU).
    return f"""table inet {TABLE} {{
    set clients {{
        type ipv4_addr
        elements = {{ {', '.join(sorted(clients))} }}
    }}
    set resolvers {{
        type ipv4_addr
        elements = {{ {', '.join(servers)} }}
    }}
    set destinations {{
        type ipv4_addr . ipv4_addr
        flags timeout
    }}
    chain outbound {{
        ct state invalid drop
        ct direction original ct status dnat ct original ip daddr {gateway} ip daddr {private_backends} counter accept
        ip saddr @clients ip daddr @resolvers meta l4proto {{ tcp, udp }} th dport 53 accept
        ip saddr . ip daddr @destinations accept
        counter drop
    }}
    chain inbound {{
        ct state invalid drop
        ct direction reply ct state {{ established, related }} ct status dnat ct original ip daddr {gateway} ct reply ip saddr {private_backends} counter accept
        ct direction reply ct state {{ established, related }} ct original ip saddr . ct original ip daddr @destinations accept
        ct direction reply ct state {{ established, related }} ct original ip saddr @clients ct original ip daddr @resolvers ct protocol {{ tcp, udp }} ct original proto-dst 53 accept
        counter drop
    }}
    chain forward {{
        type filter hook forward priority -10; policy accept;
        iifname "{interface}" jump outbound
        oifname "{interface}" jump inbound
    }}
    chain postrouting {{
        type nat hook postrouting priority 99; policy accept;
        iifname "{interface}" ip saddr @clients masquerade
    }}
}}
"""


def setup(interface, clients, servers, gateway):
    if Path(f"/sys/class/net/{interface}/master").exists():
        raise ValueError("Domain exceptions require a routed AP, not a bridge/bond member")
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        raise ValueError("IPv4 forwarding is disabled on the host")
    script = firewall(interface, clients, servers, gateway)
    if table_exists():
        script = f"delete table inet {TABLE}\n" + script
    # Replacement is one transaction: no unguarded interval, no stale grants.
    nft(script)
    remove_forward_rules()
    # nft 'accept' alone cannot override the host's iptables FORWARD policy.
    # These permits are safe only behind the already-installed nft guard.
    for match in (["-i", interface],
                  ["-o", interface, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"]):
        command(["iptables-nft", "-w", "5", "-I", "FORWARD", "1", *match,
                 "-m", "comment", "--comment", COMMENT, "-j", "ACCEPT"])
    log(f"Domain exceptions enabled for {len(clients)} client(s); DNS: {', '.join(servers)}")


def resolve(domain, server):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [server]
    resolver.timeout = 2
    resolver.lifetime = 4
    # An absolute name prevents host search domains from widening a grant.
    answer = resolver.resolve(domain + ".", "A", search=False)
    # Answer.expiration includes the lowest TTL in the CNAME chain.
    ttl = max(0, answer.expiration - time.time())
    now = time.monotonic()
    addresses = {}
    for record in answer:
        address = ipaddress.IPv4Address(record.address)
        # DNS rebinding must not open access to local/private networks.
        if address.is_global and not (address.is_multicast or address.is_reserved):
            if ttl > 0:
                addresses[str(address)] = now + ttl
    return addresses, now + max(1, min(60, ttl / 2))


def destination_update(clients, cache, now):
    grants = {}
    for client, domains in clients.items():
        for (domain, _server), addresses in cache.items():
            if domain not in domains:
                continue
            for address, expiry in addresses.items():
                if expiry > now:
                    pair = (client, address)
                    grants[pair] = max(grants.get(pair, 0), expiry)
    elements = []
    for (client, address), expiry in sorted(grants.items()):
        milliseconds = int((expiry - now) * 1000)
        if milliseconds > 0:
            elements.append(f"{client} . {address} timeout {milliseconds}ms")
    script = f"flush set inet {TABLE} destinations\n"
    if elements:
        script += f"add element inet {TABLE} destinations {{ {', '.join(elements)} }}\n"
    return script


def watch(clients, servers):
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    domains = set().union(*clients.values())
    due = {(domain, server): 0 for domain in domains for server in servers}
    cache = {key: {} for key in due}
    pending = {}
    errors = {}
    # Each configured resolver is queried, since clients may use any of them.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
    try:
        while not stop.is_set():
            now = time.monotonic()
            changed = False
            for key in list(pending):
                future = pending[key]
                if not future.done():
                    continue
                del pending[key]
                try:
                    addresses, due[key] = future.result()
                    cache[key].update(addresses)
                    if addresses:
                        errors.pop(key, None)
                    elif errors.get(key) != "No public IPv4 answers with a positive TTL":
                        errors[key] = "No public IPv4 answers with a positive TTL"
                        log(f"{key[0]} via {key[1]}: {errors[key]}")
                except dns.exception.DNSException as error:
                    due[key] = now + 5
                    message = str(error)
                    if errors.get(key) != message:
                        log(f"{key[0]} via {key[1]}: {message}; grants expire at their DNS TTL")
                        errors[key] = message
                changed = True
            for key, addresses in cache.items():
                for address, expiry in list(addresses.items()):
                    if expiry <= now:
                        del addresses[address]
                        changed = True
                if key not in pending and due[key] <= now:
                    pending[key] = pool.submit(resolve, *key)
            if changed:
                # An atomic set update; kernel timeouts also close grants if
                # this worker crashes or DNS stops answering. No stale fallback.
                nft(destination_update(clients, cache, time.monotonic()))
            stop.wait(0.25)
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


def main():
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    if mode == "cleanup":
        cleanup()
        return
    if mode not in ("setup", "watch"):
        raise ValueError("Usage: domain-access.py setup|watch|cleanup")
    options = json.loads(OPTIONS.read_text())
    settings = read_settings(options)
    if settings is None:
        if mode == "setup":
            cleanup()
        return
    interface, clients = settings
    servers = dns_servers(options)
    if mode == "setup":
        setup(interface, clients, servers, options["address"])
    else:
        watch(clients, servers)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) else str(error)
        log(f"ERROR: {detail}")
        sys.exit(1)
