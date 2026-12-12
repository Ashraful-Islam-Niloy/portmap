"""What changed between two scans, per host: new ports, closed ports, new hosts, hosts gone."""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import Scan


@dataclass
class HostDiff:
    address: str
    status: str  # new-host | gone-host | changed | unchanged
    new_ports: list[str] = field(default_factory=list)
    closed_ports: list[str] = field(default_factory=list)


@dataclass
class ScanDiff:
    before: Scan
    after: Scan
    hosts: list[HostDiff]

    def summary(self) -> dict[str, int]:
        out = {"new-host": 0, "gone-host": 0, "changed": 0, "unchanged": 0}
        for h in self.hosts:
            out[h.status] += 1
        return out


def compare(before: Scan, after: Scan) -> ScanDiff:
    before_ports, after_ports = before.port_set(), after.port_set()
    addrs = sorted(set(before_ports) | set(after_ports))
    hosts = []
    for addr in addrs:
        b, a = before_ports.get(addr), after_ports.get(addr)
        if b is None:
            hosts.append(HostDiff(addr, "new-host", sorted(a)))
        elif a is None:
            hosts.append(HostDiff(addr, "gone-host", closed_ports=sorted(b)))
        else:
            new, closed = sorted(a - b), sorted(b - a)
            hosts.append(HostDiff(addr, "changed" if (new or closed) else "unchanged", new, closed))
    return ScanDiff(before, after, hosts)
