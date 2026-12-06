"""Opt-in Linux/root test. All routes/firewall changes stay in temporary namespaces."""

import importlib.util
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import unittest

MODULE = Path(__file__).resolve().parents[1] / "hassio-access-point/domain-access.py"
spec = importlib.util.spec_from_file_location("domain_access", MODULE)
access = importlib.util.module_from_spec(spec)
spec.loader.exec_module(access)

# The server answers every DNS name, proving that DNS is not domain-filtered.
SERVER = r'''
import socketserver, struct, threading
import dns.message, dns.rrset

def answer(wire):
    query = dns.message.from_wire(wire)
    response = dns.message.make_response(query)
    response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", "93.184.216.35"))
    return response.to_wire()

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        sock.sendto(answer(wire), self.client_address)

class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        size = struct.unpack("!H", self.rfile.read(2))[0]
        wire = answer(self.rfile.read(size))
        self.wfile.write(struct.pack("!H", len(wire)) + wire)

class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        sock.sendto(wire, self.client_address)

class StreamEcho(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        self.wfile.write(self.rfile.readline(256))

servers = [socketserver.ThreadingUDPServer(("198.18.0.2", 53), UDP),
           socketserver.ThreadingTCPServer(("198.18.0.2", 53), TCP),
           socketserver.ThreadingUDPServer(("93.184.216.34", 9999), Echo),
           socketserver.ThreadingTCPServer(("0.0.0.0", 1883), StreamEcho)]
for server in servers:
    threading.Thread(target=server.serve_forever, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
'''


@unittest.skipUnless(os.environ.get("HAP_NETNS_TEST") == "1", "Set HAP_NETNS_TEST=1 explicitly")
class NetworkTest(unittest.TestCase):
    def run_command(self, *args, **kwargs):
        return subprocess.run(list(args), check=True, text=True, capture_output=True, timeout=15, **kwargs)

    def ns(self, namespace, *args, **kwargs):
        return self.run_command("ip", "netns", "exec", namespace, *args, **kwargs)

    def router_python(self, body):
        code = (f"import importlib.util, time\nspec = importlib.util.spec_from_file_location('access', {str(MODULE)!r})\n"
                "access = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(access)\n" + body)
        return self.ns(self.router, sys.executable, "-c", code)

    def setUp(self):
        if os.geteuid() != 0:
            self.fail("This opt-in test needs root and network namespace privileges")
        for binary in ("ip", "nft", "iptables-nft", "ping", "sysctl"):
            if not shutil.which(binary):
                self.fail(f"Missing test dependency: {binary}")
        prefix = f"hap-test-{os.getpid()}"
        self.router, self.client, self.server = [prefix + suffix for suffix in ("-r", "-c", "-s")]
        self.namespaces = []
        self.server_process = None
        self.addCleanup(self.remove_namespaces)
        for name in (self.router, self.client, self.server):
            self.run_command("ip", "netns", "add", name)
            self.namespaces.append(name)
            self.ns(name, "ip", "link", "set", "lo", "up")
        self.ns(self.router, "ip", "link", "add", "ap0", "type", "veth", "peer", "name", "client0", "netns", self.client)
        self.ns(self.router, "ip", "link", "add", "wan0", "type", "veth", "peer", "name", "server0", "netns", self.server)
        for namespace, interface, addresses in (
            (self.router, "ap0", ["192.168.99.1/24", "fd42:99::1/64"]),
            (self.client, "client0", ["192.168.99.10/24", "192.168.99.11/24", "192.168.99.12/24", "fd42:99::10/64"]),
            (self.router, "wan0", ["198.18.0.1/24", "172.30.33.1/24", "fd42:10::1/64"]),
            (self.server, "server0", ["198.18.0.2/24", "172.30.33.2/24", "fd42:10::2/64"]),
            (self.server, "lo", ["93.184.216.34/32", "93.184.216.35/32", "93.184.216.36/32", "2001:db8::2/128"]),
        ):
            for address in addresses:
                args = ["ip", "addr", "add", address, "dev", interface]
                if ":" in address:
                    args.append("nodad")
                self.ns(namespace, *args)
            self.ns(namespace, "ip", "link", "set", interface, "up")
        self.ns(self.client, "ip", "route", "add", "default", "via", "192.168.99.1")
        self.ns(self.client, "ip", "-6", "route", "add", "default", "via", "fd42:99::1")
        self.ns(self.router, "ip", "route", "add", "93.184.216.0/24", "via", "198.18.0.2")
        self.ns(self.router, "ip", "-6", "route", "add", "2001:db8::/64", "via", "fd42:10::2")
        self.ns(self.server, "ip", "route", "add", "192.168.99.0/24", "via", "172.30.33.1")
        self.ns(self.server, "ip", "-6", "route", "add", "fd42:99::/64", "via", "fd42:10::1")
        self.ns(self.router, "sysctl", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
        # Deliberately permissive pre-existing rules must not bypass the guard.
        self.ns(self.router, "iptables-nft", "-P", "FORWARD", "DROP")
        self.ns(self.router, "iptables-nft", "-A", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
        self.ns(self.router, "iptables-nft", "-A", "FORWARD", "-i", "ap0", "-m", "comment", "--comment", "unrelated", "-j", "ACCEPT")
        self.ns(self.router, "iptables-nft", "-t", "nat", "-A", "POSTROUTING", "-o", "wan0", "-j", "MASQUERADE")
        self.server_process = subprocess.Popen(["ip", "netns", "exec", self.server, sys.executable, "-u", "-c", SERVER],
                                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready, _, _ = select.select([self.server_process.stdout], [], [], 5)
        self.assertTrue(ready, "Test DNS/echo server failed to start")
        self.assertEqual(self.server_process.stdout.readline().strip(), "ready")

    def remove_namespaces(self):
        if self.server_process is not None:
            self.server_process.terminate()
            try:
                self.server_process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                self.server_process.kill()
                self.server_process.communicate()
        for name in reversed(self.namespaces):
            subprocess.run(["ip", "netns", "del", name], check=False, capture_output=True)

    def ping(self, source, target):
        result = subprocess.run(["ip", "netns", "exec", self.client, "ping", "-n", "-c", "1", "-W", "1",
                                 "-I", source, target], capture_output=True, timeout=5)
        return result.returncode == 0

    def dns_query(self, client, tcp):
        code = ("import dns.resolver\nr = dns.resolver.Resolver(configure=False)\n"
                "r.nameservers = ['198.18.0.2']\nr.timeout = 1\nr.lifetime = 1\n"
                f"a = r.resolve('not-allowed.example.', 'A', source={client!r}, tcp={tcp!r})\n"
                "assert a[0].address == '93.184.216.35'\n")
        return self.ns(self.client, sys.executable, "-c", code)

    def tcp_probe(self, client, target, port, allowed=True):
        # Test TCP request/reply transport, not MQTT application semantics.
        self.ns(self.client, sys.executable, "-c", f"""
import socket
try:
    with socket.create_connection(({target!r}, {port}), timeout=1,
                                  source_address=({client!r}, 0)) as sock:
        sock.sendall(b'published-service-test\\n')
        with sock.makefile('rb') as stream:
            assert stream.readline() == b'published-service-test\\n'
except socket.timeout:
    if {allowed!r}:
        raise
else:
    assert {allowed!r}, 'Disallowed connection passed the firewall'
""")

    def test_published_host_port_with_internet_blocked(self):
        # Simulate Docker: AP:1887 -> private container:1883. Also install
        # counterexamples to ensure neither arbitrary DNAT nor LAN is opened.
        for original, port, backend in (
            ("192.168.99.1", 1887, "172.30.33.2"),
            ("198.18.0.1", 1887, "172.30.33.2"),
            ("192.168.99.1", 1888, "93.184.216.35"),
        ):
            self.ns(self.router, "iptables-nft", "-t", "nat", "-A", "PREROUTING",
                    "-i", "ap0", "-d", original, "-p", "tcp", "--dport", str(port),
                    "-j", "DNAT", "--to-destination", backend + ":1883")
        # No pre-existing global masquerade: only the helper's scoped NAT and
        # the backend's return route should be necessary.
        self.ns(self.router, "iptables-nft", "-t", "nat", "-D", "POSTROUTING",
                "-o", "wan0", "-j", "MASQUERADE")
        self.tcp_probe("192.168.99.12", "172.30.33.2", 1883)
        self.tcp_probe("192.168.99.12", "192.168.99.1", 1887)
        self.tcp_probe("192.168.99.12", "198.18.0.1", 1887)
        self.tcp_probe("192.168.99.12", "192.168.99.1", 1888)
        self.router_python("access.setup('ap0', {'192.168.99.12': {'api.github.com', 'valetudo.pool.ntp.org'}}, "
                           "['198.18.0.2'], '192.168.99.1')\n")
        # No DNS grants are installed. Both a listed and an unlisted client
        # retain local service access, just as with a native INPUT service.
        for client in ("192.168.99.12", "192.168.99.10"):
            self.tcp_probe(client, "192.168.99.1", 1887)
            self.tcp_probe(client, "172.30.33.2", 1883, allowed=False)
            self.tcp_probe(client, "198.18.0.1", 1887, allowed=False)
            self.tcp_probe(client, "192.168.99.1", 1888, allowed=False)
            self.tcp_probe(client, "93.184.216.35", 1883, allowed=False)

    def test_firewall_dns_isolation_ttl_and_cleanup(self):
        self.assertTrue(self.ping("192.168.99.12", "93.184.216.34"), "IPv4 baseline must work")
        self.assertTrue(self.ping("fd42:99::10", "2001:db8::2"), "IPv6 baseline must work")
        self.router_python("access.setup('ap0', {'192.168.99.10': {'a.example'}, '192.168.99.11': {'b.example'}}, ['198.18.0.2'], '192.168.99.1')\n")
        self.assertFalse(self.ping("192.168.99.10", "93.184.216.34"), "An empty grant set must deny access")
        self.router_python("access.nft(access.destination_update(\n"
                           "    {'192.168.99.10': {'a.example'}, '192.168.99.11': {'b.example'}},\n"
                           "    {('a.example', '198.18.0.2'): {'93.184.216.34': time.monotonic() + 60},\n"
                           "     ('b.example', '198.18.0.2'): {'93.184.216.35': time.monotonic() + 60}}, time.monotonic()))\n")
        self.assertTrue(self.ping("192.168.99.10", "93.184.216.34"))
        self.assertTrue(self.ping("192.168.99.11", "93.184.216.35"))
        self.assertFalse(self.ping("192.168.99.10", "93.184.216.35"))
        self.assertFalse(self.ping("192.168.99.11", "93.184.216.34"))
        self.assertFalse(self.ping("192.168.99.12", "93.184.216.34"))
        self.assertFalse(self.ping("192.168.99.10", "93.184.216.36"))
        self.assertFalse(self.ping("fd42:99::10", "2001:db8::2"))
        for tcp in (False, True):
            self.dns_query("192.168.99.10", tcp)
            with self.assertRaises(subprocess.CalledProcessError):
                self.dns_query("192.168.99.12", tcp)
        # Keep the same UDP tuple alive across expiry: an ESTABLISHED accept
        # elsewhere in the host firewall must not preserve expired access.
        self.router_python("access.nft(access.destination_update({'192.168.99.10': {'a.example'}},\n"
                           "    {('a.example', '198.18.0.2'): {'93.184.216.34': time.monotonic() + 2}}, time.monotonic()))\n")
        self.ns(self.client, sys.executable, "-c", """
import socket, time
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('192.168.99.10', 0))
sock.connect(('93.184.216.34', 9999))
sock.settimeout(1)
sock.send(b'before')
assert sock.recv(64) == b'before'
time.sleep(2.5)
sock.send(b'after')
try:
    sock.recv(64)
except socket.timeout:
    pass
else:
    raise AssertionError('Expired ESTABLISHED connection still passed')
""")
        # Restart replaces the old table and leaves no duplicate own rules.
        self.router_python("access.setup('ap0', {'192.168.99.10': {'a.example'}}, ['198.18.0.2'], '192.168.99.1')\n")
        rules = self.ns(self.router, "iptables-nft", "-S", "FORWARD").stdout
        self.assertEqual(rules.count("ap-addon-domains"), 2)
        self.assertIn("unrelated", rules)
        self.ns(self.router, "ip", "link", "set", "ap0", "down")
        self.router_python("access.cleanup()\nassert not access.table_exists()\n")
        rules = self.ns(self.router, "iptables-nft", "-S", "FORWARD").stdout
        self.assertNotIn("ap-addon-domains", rules)
        self.assertIn("unrelated", rules)


if __name__ == "__main__":
    unittest.main()
