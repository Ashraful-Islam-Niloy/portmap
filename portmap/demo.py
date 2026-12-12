"""Writes two made-up Nmap XML scans so the tool can be tried without scanning anything."""
from __future__ import annotations

from pathlib import Path


def _nmap(hosts: list[tuple[str, str, list[tuple[int, str, str]]]]) -> str:
    body = ""
    for ip, name, ports in hosts:
        names = f'<hostnames><hostname name="{name}"/></hostnames>' if name else "<hostnames/>"
        port_xml = "".join(
            f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="{svc}" product="{prod}"/></port>' for n, svc, prod in ports
        )
        body += f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>{names}<ports>{port_xml}</ports></host>'
    return f'<?xml version="1.0"?><nmaprun scanner="nmap">{body}</nmaprun>'


def write_demo(out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    before = out / "before.xml"
    after = out / "after.xml"
    before.write_text(_nmap([
        ("10.0.0.5", "web01", [(22, "ssh", "OpenSSH"), (80, "http", "Apache"), (3306, "mysql", "MySQL")]),
        ("10.0.0.9", "mail01", [(25, "smtp", "Postfix"), (443, "https", "nginx")]),
    ]), encoding="utf-8")
    after.write_text(_nmap([
        ("10.0.0.5", "web01", [(22, "ssh", "OpenSSH"), (80, "http", "Apache"), (8080, "http-proxy", "Jetty")]),
        ("10.0.0.20", "new-host", [(3389, "ms-wbt-server", "")]),
    ]), encoding="utf-8")
    return before, after
