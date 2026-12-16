"""Which DNS host manages a domain, recognised from the hostnames of its NS records. Used only to tell the customer
where to add the verification record: an unknown host is simply not named."""
from __future__ import annotations

from collections import Counter

# (hostname suffix, provider). A suffix matches the name itself or any host below it.
_SUFFIXES: tuple[tuple[str, str], ...] = (
    ("cloudflare.com", "Cloudflare"),
    ("domaincontrol.com", "GoDaddy"),
    ("registrar-servers.com", "Namecheap"),
    ("googledomains.com", "Google Cloud DNS"),
    ("googledomains.net", "Google Cloud DNS"),
    ("azure-dns.com", "Azure DNS"),
    ("azure-dns.net", "Azure DNS"),
    ("azure-dns.org", "Azure DNS"),
    ("azure-dns.info", "Azure DNS"),
    ("easydns.com", "easyDNS"),
    ("easydns.net", "easyDNS"),
    ("easydns.org", "easyDNS"),
    ("easydns.info", "easyDNS"),
    ("digitalocean.com", "DigitalOcean"),
    ("first-ns.de", "Hetzner"),
    ("second-ns.de", "Hetzner"),
    ("second-ns.com", "Hetzner"),
    ("hetzner.com", "Hetzner"),
    ("ovh.net", "OVH"),
    ("ovh.com", "OVH"),
    ("gandi.net", "Gandi"),
    ("whogohost.com", "Whogohost"),
    ("name-services.com", "Name.com"),
    ("nsone.net", "NS1"),
    ("dnsmadeeasy.com", "DNS Made Easy"),
    ("dynect.net", "Oracle Dyn"),
    ("ultradns.com", "UltraDNS"),
    ("ultradns.net", "UltraDNS"),
    ("linode.com", "Linode"),
    ("vercel-dns.com", "Vercel"),
    ("netlify.com", "Netlify"),
    ("wixdns.net", "Wix"),
    ("ui-dns.com", "IONOS"),
    ("ui-dns.de", "IONOS"),
    ("ui-dns.org", "IONOS"),
    ("ui-dns.biz", "IONOS"),
    ("123-reg.co.uk", "123 Reg"),
    ("worldnic.com", "Network Solutions"),
    ("hostgator.com", "HostGator"),
    ("bluehost.com", "Bluehost"),
    ("he.net", "Hurricane Electric"),
    ("dnsimple.com", "DNSimple"),
    ("dns-parking.com", "Hostinger"),
    ("squarespacedns.com", "Squarespace"),
)
# Substrings of a hostname (AWS Route 53 names are ns-123.awsdns-45.org, .com, .net, .co.uk).
_CONTAINS: tuple[tuple[str, str], ...] = (("awsdns-", "AWS Route 53"),)


def provider_for(ns_hosts: list[str]) -> str | None:
    """The provider most of the given NS hostnames belong to, or None when none is recognised."""
    seen: Counter[str] = Counter()
    for raw in ns_hosts:
        host = (raw or "").strip().lower().rstrip(".")
        if not host:
            continue
        for needle, name in _CONTAINS:
            if needle in host:
                seen[name] += 1
                break
        else:
            for suffix, name in _SUFFIXES:
                if host == suffix or host.endswith("." + suffix):
                    seen[name] += 1
                    break
    return seen.most_common(1)[0][0] if seen else None
