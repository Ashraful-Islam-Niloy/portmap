"""Readers for Nmap XML and a generic CSV/JSON port list.

Generic CSV: host,port,proto,service[,version][,hostname]
Generic JSON: [{"host": "...", "port": 80, "proto": "tcp", "service": "http", "version": "...", "hostname": "..."}]
"""
from __future__ import annotations

import csv
import io
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from .models import Host, Port, Scan, categorize


class ParseError(ValueError):
    pass


def _read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ParseError(f"cannot read {path}: {exc}") from None


def parse_nmap_xml(data: bytes, label: str) -> Scan:
    if b"<!ENTITY" in data:
        raise ParseError("refusing XML with entity declarations")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ParseError(f"not valid XML ({exc}). Was the scan interrupted?") from None
    if root.tag != "nmaprun":
        raise ParseError("not an Nmap XML file (expected <nmaprun>); create one with: nmap -oX scan.xml ...")
    scan = Scan(label)
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        name = next((n.get("name") for n in h.findall("./hostnames/hostname") if n.get("name")), "")
        host = Host(addr, name)
        for p in h.findall("./ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            number = int(p.get("portid", 0))
            proto = p.get("protocol", "tcp")
            svc = p.find("service")
            service = (svc.get("name") if svc is not None else None) or ""
            version = " ".join(filter(None, (svc.get("product") if svc is not None else None, svc.get("version") if svc is not None else None)))
            host.ports.append(Port(number, proto, service, version, categorize(number, service)))
        host.ports.sort(key=lambda p: (p.proto, p.number))
        scan.hosts.append(host)
    scan.hosts.sort(key=lambda h: h.address)
    return scan


def _row_to_port(row: dict) -> tuple[str, str, Port]:
    row = {str(k).strip().lower(): v for k, v in row.items()}
    host = str(row.get("host") or row.get("ip") or row.get("address") or "").strip()
    if not host:
        raise ParseError(f"row has no host/ip/address: {row}")
    try:
        number = int(row.get("port"))
    except (TypeError, ValueError):
        raise ParseError(f"row has no valid port: {row}") from None
    proto = str(row.get("proto") or "tcp").strip().lower()
    service = str(row.get("service") or "").strip()
    version = str(row.get("version") or "").strip()
    hostname = str(row.get("hostname") or "").strip()
    return host, hostname, Port(number, proto, service, version, categorize(number, service))


def _assemble(rows: list[tuple[str, str, Port]], label: str) -> Scan:
    scan = Scan(label)
    by_addr: dict[str, Host] = {}
    for addr, hostname, port in rows:
        host = by_addr.setdefault(addr, Host(addr, hostname))
        if hostname and not host.hostname:
            host.hostname = hostname
        host.ports.append(port)
    for host in by_addr.values():
        host.ports.sort(key=lambda p: (p.proto, p.number))
    scan.hosts = sorted(by_addr.values(), key=lambda h: h.address)
    return scan


def parse_generic_csv(data: bytes, label: str) -> Scan:
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig", errors="replace")))
    names = {(f or "").strip().lower() for f in (reader.fieldnames or [])}
    if not names & {"host", "ip", "address"} or "port" not in names:
        raise ParseError("CSV needs at least host/ip/address and port columns")
    rows = []
    for n, row in enumerate(reader, 2):
        try:
            rows.append(_row_to_port(row))
        except ParseError as exc:
            raise ParseError(f"row {n}: {exc}") from None
    return _assemble(rows, label)


def parse_generic_json(data: bytes, label: str) -> Scan:
    try:
        items = json.loads(data.decode("utf-8-sig", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON: {exc}") from None
    if not isinstance(items, list):
        raise ParseError("expected a JSON list of {host, port, proto, service} objects")
    rows = []
    for n, row in enumerate(items, 1):
        if not isinstance(row, dict):
            raise ParseError(f"entry {n} is not an object")
        try:
            rows.append(_row_to_port(row))
        except ParseError as exc:
            raise ParseError(f"entry {n}: {exc}") from None
    return _assemble(rows, label)


def detect_format(path: Path, data: bytes) -> str:
    head = data[:4096].lstrip(b"\xef\xbb\xbf").lstrip()
    if head.startswith(b"<"):
        return "nmap"
    if path.suffix.lower() == ".csv":
        return "csv"
    return "json"


def load_scan(path: str | Path, fmt: str | None = None) -> Scan:
    p = Path(path)
    data = _read_bytes(p)
    if not data.strip():
        raise ParseError(f"{p} is empty")
    fmt = fmt or detect_format(p, data)
    parsers = {"nmap": parse_nmap_xml, "csv": parse_generic_csv, "json": parse_generic_json}
    if fmt not in parsers:
        raise ParseError(f"unknown format {fmt!r} (use nmap, csv or json)")
    try:
        return parsers[fmt](data, p.name)
    except ParseError as exc:
        raise ParseError(f"{p.name}: {exc}") from None
