"""TEAM-OWNED CORE (PS-06: "relationship linking").

Works out which service, which configuration block and which live endpoint
belong together, using ports only:

    app listens on P   <-  proxy_pass goes to P
    proxy listens on Q  =  endpoint answers on Q

If two answers fit, nothing is linked and the tie is reported as a gap.
"""
from dataclasses import dataclass, field

ANY = {"*", "0.0.0.0", "[::]"}
LOCAL = {"127.0.0.1", "localhost", "::1", "[::1]"}


@dataclass
class Service:
    name: str
    listens: list = field(default_factory=list)     # (port, where we learned it)
    host: str | None = None                         # only if the owner supplies it


@dataclass
class Route:
    endpoint: str
    service: str | None
    server: object | None           # config_nginx.ServerBlock
    sni: str | None = None
    basis: tuple = ()               # why we believe these belong together
    protocol: str = "TLS"
    governor: object | None = None  # another block, if that one decides this endpoint's key-exchange groups


@dataclass
class Links:
    routes: list = field(default_factory=list)
    gaps: list = field(default_factory=list)


def _same_host(service, target):
    return service.host is None or service.host == target or {service.host, target} <= LOCAL


def _service_for(host, port, services, gaps, asked_by):
    fits = [(s, where) for s in services for p, where in s.listens if p == port and _same_host(s, host)]
    names = sorted({s.name for s, _ in fits})
    if len(names) > 1:
        gaps.append(f"{asked_by}: port {port} fits more than one service ({', '.join(names)}); add `host` to settle it")
        return None, None
    return fits[0] if fits else (None, None)


def _blocks_at(ip, port, servers):
    """Return (blocks nginx uses for this address, the default one). A block that names the address
    exactly hides those that listen on every address. Without a mark, the first block is the default."""
    fits = [(s, a) for s in servers for a, p, tls in s.listens if tls and p == port and (a in ANY or a == ip)]
    exact = [(s, a) for s, a in fits if a == ip]
    fits = exact or fits
    blocks = list({id(s): s for s, _ in fits}.values())
    return blocks, next((s for s, a in fits if (a, port) in s.default_for), blocks[0] if blocks else None)


def link(services, servers, endpoints, ssh=frozenset()):
    """`ssh` names the endpoints that speak SSH. All others speak TLS."""
    links, linked, seen_blocks = Links(), set(), set()
    for endpoint in endpoints:
        ip, _, port = endpoint.rpartition(":")
        protocol = "SSH" if endpoint in ssh else "TLS"
        blocks, default = _blocks_at(ip, int(port), [s for s in servers if s.protocol == protocol])
        for block in blocks:
            seen_blocks.add(block.where)
            basis, governor = f"{block.where} listens on {port}", None if block is default else default
            sni = block.names[0] if block.names else None
            found = False
            if protocol == "SSH":                       # nothing stands behind it, so the owner has to name its service
                service, where = _service_for(ip, int(port), services, links.gaps, block.where)
                if service:
                    found = True
                    linked.add(service.name)
                    links.routes.append(Route(endpoint, service.name, block, None, (basis, f"{where} names port {port}"), protocol, governor))
            for host, target in block.targets:
                service, where = _service_for(host, target, services, links.gaps, block.where)
                if service:
                    found = True
                    linked.add(service.name)
                    links.routes.append(Route(endpoint, service.name, block, sni,
                                              (basis, f"it forwards to {host}:{target}", f"{where} listens on {target}"),
                                              protocol, governor))
            if not found:
                links.routes.append(Route(endpoint, None, block, sni, (basis,), protocol, governor))
                links.gaps.append(f"{endpoint}: {block.where} serves it, but no scanned service was matched behind it")
        if not blocks:
            service, where = _service_for(ip, int(port), services, links.gaps, endpoint)
            if service:
                linked.add(service.name)
            else:
                links.gaps.append(f"{endpoint}: no configuration or service was matched to this endpoint")
            links.routes.append(Route(endpoint, service.name if service else None, None, None,
                                      (f"{where} listens on {port}",) if service else (), protocol))
    for s in services:
        if s.name not in linked:
            why = "no endpoint was matched" if s.listens else "its listening port is not known; add `port`"
            links.gaps.append(f"service {s.name}: {why}")
    for s in servers:
        if s.where not in seen_blocks and any(tls for _, _, tls in s.listens):
            links.gaps.append(f"{s.where}: no listed endpoint uses this server block")
    return links
