# Domain-access tests

These tests were added with the implementation. They have **not been executed in the editing environment**, which only provides file access, not a shell or a Linux networking runtime. Do not treat their presence as a passed test report.

## Unit tests (no root/network access needed)

Run from the repository root with Python 3.9+ and dnspython installed (the add-on image already contains them):

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash -n hassio-access-point/run.sh
python3 -m py_compile hassio-access-point/domain-access.py tests/*.py
```

Outside the image, install dependencies in a virtual environment, for example:

```sh
python3 -m venv .venv
.venv/bin/pip install dnspython
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
```

Coverage: opt-in behavior, client/subnet/domain validation, IDNA, custom/default DNS selection, CNAME TTL, zero TTL, public-address filtering, DNS errors, per-client isolation in set generation, independent expiry, atomic updates, rule ownership, setup order, cleanup failure and translation JSON parsing. The Docker build also syntax-compiles the runtime helper.

## Kernel integration test (explicit opt-in)

Use a **disposable Linux test machine/VM**, with root, network namespaces, a recent kernel supporting nftables concatenated timeout sets (Linux 5.6+), and `ip`, `iptables-nft`, `nft`, `ping`, `sysctl`, Python and dnspython. This is not intended to run directly on a production HAOS host. A container needs additional namespace/mount privileges beyond the add-on's normal NET_ADMIN capability.

```sh
sudo env HAP_NETNS_TEST=1 .venv/bin/python tests/integration_domain_access.py -v
```

Alternatively use the system Python if dnspython is installed there. Without `HAP_NETNS_TEST=1`, the integration test is skipped. It creates three uniquely named network namespaces and deletes them on normal completion/failure. The host's firewall, routes and sysctls are not changed. All test "public" addresses are assigned **only inside those namespaces**; no real Internet service is contacted.

It checks actual nftables syntax/application, NAT, per-client destination isolation, denying unlisted clients/addresses despite permissive host rules, unrestricted DNS names over custom UDP/TCP DNS, IPv6 bypass prevention, expiry of an existing UDP connection, restart rule replacement and cleanup without deleting unrelated rules.

The published-service regression test simulates Docker DNAT from `192.168.99.1:1887` to a private backend on port 1883. It checks TCP request/reply access for listed and unlisted clients with an empty Internet destination set, and verifies that direct private-IP access, DNAT on a different original address, and DNAT to a public backend are still blocked. This tests the network transport, not a real MQTT broker or Docker daemon. These regression tests also have **not been executed here**.

If the test process is forcibly killed, temporary namespaces may remain. Identify the exact `hap-test-<PID>-r/-c/-s` names with `ip netns list`, stop processes in those namespaces and remove only those test namespaces.

## Home Assistant acceptance checklist

After building/installing version 0.5.4.7 on a test host:

1. Save the new nested `client_domain_access` list using the add-on YAML editor. Reserve the selected IP and verify the device's actual IP, default gateway and DHCP-provided custom DNS servers.
2. With Internet access false and the list empty, verify unchanged prior behavior; with Internet access true and entries present, verify unrestricted prior Internet access and no `inet hassio_ap_domains` table.
3. With Internet access false and entries present, verify allowed real endpoints for each selected client, blocked unlisted destinations (on **different IPs**), and no Internet grants for unlisted clients. Check `nft list table inet hassio_ap_domains` in the add-on's network namespace. Verify native host services and a real MQTT connection to the AP IP's Docker-published port (e.g. `192.168.99.1:1887`) from both a listed and an unlisted client. Local service access must not depend on DNS grants. Confirm direct access to the private container IP remains blocked.
4. Resolve an unlisted domain through the configured custom DNS server over both UDP and TCP: DNS should still answer, but connecting to an unlisted destination IP should fail. Test the DHCP-disabled/manual-client configuration too.
5. Check IPv6 forwarding is denied. Test an already-open disallowed connection after enabling exceptions, and revoke a grant while a connection is open.
6. Simulate upstream DNS failure: existing addresses must expire at their own TTL, without unrestricted fallback. Restore DNS and verify recovery. Stop/kill the updater and confirm the add-on stops the AP.
7. Restart repeatedly, change the allowlist/interface, then disable exceptions and stop the add-on. Check for duplicate or leftover own permit rules; unrelated host rules must remain unchanged.
8. Test actual device workflows, including redirects/authentication/CDN names, on the target architecture and HAOS version. Shared-IP access and independently differing DNS answers remain documented limitations, not guarantees tested away by this suite.
