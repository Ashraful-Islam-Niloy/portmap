from __future__ import annotations

from dataclasses import dataclass, field

# Coarse service categories used for colour-coding the map. Anything not
# recognised falls into "other". This is a convenience grouping, not a
# security classification -- a port in one category can still run anything.
CATEGORY_BY_PORT = {
    21: "file-transfer", 22: "remote-access", 23: "remote-access", 25: "mail", 53: "dns",
    80: "web", 110: "mail", 111: "rpc", 135: "rpc", 139: "file-sharing", 143: "mail",
    389: "directory", 443: "web", 445: "file-sharing", 465: "mail", 587: "mail",
    636: "directory", 993: "mail", 995: "mail", 1433: "database", 1521: "database",
    3306: "database", 3389: "remote-access", 5432: "database", 5900: "remote-access",
    5985: "remote-access", 5986: "remote-access", 6379: "database", 8080: "web", 8443: "web",
    27017: "database",
}
CATEGORY_BY_SERVICE_HINT = {
    "ssh": "remote-access", "telnet": "remote-access", "rdp": "remote-access", "vnc": "remote-access",
    "winrm": "remote-access", "http": "web", "https": "web", "smtp": "mail", "pop3": "mail", "imap": "mail",
    "smb": "file-sharing", "netbios": "file-sharing", "ftp": "file-transfer", "sql": "database",
    "mysql": "database", "postgres": "database", "mongo": "database", "redis": "database",
    "ldap": "directory", "dns": "dns", "rpc": "rpc",
}
CATEGORY_COLOUR = {
    "web": "#58a6ff", "remote-access": "#f85149", "database": "#bc8cff", "file-sharing": "#ff8c42",
    "file-transfer": "#e3b341", "mail": "#3fb950", "directory": "#39c5cf", "dns": "#8b949e", "rpc": "#8b949e",
    "other": "#8b949e",
}


def categorize(port: int, service: str) -> str:
    hint = (service or "").lower()
    for key, cat in CATEGORY_BY_SERVICE_HINT.items():
        if key in hint:
            return cat
    return CATEGORY_BY_PORT.get(port, "other")


@dataclass(frozen=True)
class Port:
    number: int
    proto: str
    service: str
    version: str
    category: str

    @property
    def key(self) -> str:
        return f"{self.number}/{self.proto}"


@dataclass
class Host:
    address: str
    hostname: str = ""
    ports: list[Port] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.address} ({self.hostname})" if self.hostname else self.address


@dataclass
class Scan:
    label: str
    hosts: list[Host] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def port_set(self) -> dict[str, set[str]]:
        return {h.address: {p.key for p in h.ports} for h in self.hosts}
