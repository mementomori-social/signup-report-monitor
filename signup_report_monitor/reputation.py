"""Abuse and reputation checks the daemon runs itself before the AI analysis.

The model's own web lookups are unreliable (AbuseIPDB and similar sites block
automated fetches), so the daemon queries the sources directly and hands the
results to the model as facts:

- IP: DNS blocklists (Spamhaus ZEN, SpamCop, Barracuda, DroneBL, PSBL,
  blocklist.de), the Tor exit list, StopForumSpam, proxycheck.io and, with a
  key, AbuseIPDB
- Email and website domains: Spamhaus DBL, SURBL, URIBL, the disposable email
  domain list, MX records, registration date (RDAP, whois fallback) and the
  website's front page

Spamhaus and URIBL refuse queries that come through big public resolvers, so
those zones are asked from their own name servers (needs dnspython).

Privacy: StopForumSpam gets the IP, the username and an MD5 hash of the email,
never the email itself. Every check has a short timeout and never raises.
"""

import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

try:
    import dns.message
    import dns.query
    import dns.resolver
except Exception:  # pragma: no cover - optional dependency
    dns = None

log = logging.getLogger("signup-report-monitor.reputation")

USER_AGENT = "Mozilla/5.0 (compatible; signup-report-monitor)"
HTTP_TIMEOUT = 10
DNS_TIMEOUT = 4
TOR_LIST_URL = "https://check.torproject.org/torbulkexitlist"
TOR_LIST_MAX_AGE = 6 * 3600
DISPOSABLE_URL = ("https://raw.githubusercontent.com/disposable-email-domains/"
                  "disposable-email-domains/main/disposable_email_blocklist.conf")
DISPOSABLE_MAX_AGE = 24 * 3600
MAX_SITES = 3
PAGE_BYTES = 300_000

# (label, zone, ask the zone's own name servers, return codes meaning "refused")
IP_LISTS = (
    ("Spamhaus ZEN", "zen.spamhaus.org", True, {"127.255.255.252", "127.255.255.254", "127.255.255.255"}),
    ("SpamCop", "bl.spamcop.net", False, set()),
    ("Barracuda", "b.barracudacentral.org", False, set()),
    ("DroneBL", "dnsbl.dronebl.org", False, set()),
    ("PSBL", "psbl.surriel.com", False, set()),
    ("blocklist.de", "bl.blocklist.de", False, set()),
)
DOMAIN_LISTS = (
    ("Spamhaus DBL", "dbl.spamhaus.org", True, {"127.255.255.252", "127.255.255.254", "127.255.255.255", "127.0.1.255"}),
    ("SURBL", "multi.surbl.org", False, {"127.0.0.1"}),
    ("URIBL", "multi.uribl.com", True, {"127.0.0.1"}),
)

# Spamhaus PBL lists ordinary home and mobile ranges. It is policy, not abuse.
ZEN_CODES = {
    "127.0.0.2": "SBL spam source", "127.0.0.3": "CSS spam source",
    "127.0.0.4": "XBL exploited host", "127.0.0.5": "XBL exploited host",
    "127.0.0.6": "XBL exploited host", "127.0.0.7": "XBL exploited host",
    "127.0.0.9": "DROP hijacked range",
    "127.0.0.10": "PBL end-user range, not abuse", "127.0.0.11": "PBL end-user range, not abuse",
}
DBL_CODES = {
    "127.0.1.2": "spam domain", "127.0.1.4": "phishing domain", "127.0.1.5": "malware domain",
    "127.0.1.6": "botnet C&C domain", "127.0.1.102": "abused legit spam",
    "127.0.1.103": "abused legit redirector", "127.0.1.104": "abused legit phishing",
    "127.0.1.105": "abused legit malware", "127.0.1.106": "abused legit botnet C&C",
}
URIBL_CODES = {"127.0.0.2": "black", "127.0.0.4": "grey (bulk sender, not abuse)", "127.0.0.8": "red"}

FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com",
    "proton.me", "protonmail.com", "pm.me", "tutanota.com", "tuta.io", "gmx.com",
    "gmx.de", "gmx.net", "web.de", "mail.com", "zoho.com", "yandex.com", "yandex.ru",
    "mail.ru", "fastmail.com", "hey.com", "posteo.de", "mailbox.org", "duck.com",
    "kolumbus.fi", "luukku.com", "suomi24.fi", "elisanet.fi", "outlook.fi", "hotmail.fi",
}
TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz",
    "co.jp", "com.br", "com.mx", "co.za", "com.tr", "com.cn", "co.in", "com.sg",
}
IGNORED_SITES = {
    "joinmastodon.org", "mastodon.social", "youtube.com", "youtu.be", "github.com",
    "google.com", "wikipedia.org", "bsky.app", "threads.net", "x.com", "twitter.com",
    "instagram.com", "facebook.com", "linkedin.com", "tiktok.com",
}
DOMAIN_RE = re.compile(r"(?<![@\w.-])(?:https?://)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
COMMON_WORD_TLDS = {"e.g", "i.e"}

_cache_lock = threading.Lock()
_ns_cache = {}
_tor_cache = {"at": 0.0, "ips": set()}
_disposable_cache = {"at": 0.0, "domains": set()}


def _http_get(url, headers=None, limit=PAGE_BYTES):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        return resp.status, resp.geturl(), resp.read(limit).decode("utf-8", "replace")


def _public_host(host):
    """True only if every address the host resolves to is on the public internet."""
    try:
        addrs = {info[4][0] for info in socket.getaddrinfo(host, 443)}
    except OSError:
        return False
    return bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs)


class _PublicOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _public_host(urllib.parse.urlparse(newurl).hostname or ""):
            raise urllib.error.URLError("redirect to a non-public address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_public_opener = urllib.request.build_opener(_PublicOnlyRedirects)


def _http_get_public(url):
    """GET an applicant-chosen URL without reaching this host or its network."""
    if not _public_host(urllib.parse.urlparse(url).hostname or ""):
        raise urllib.error.URLError("non-public address")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with _public_opener.open(req, timeout=HTTP_TIMEOUT) as resp:
        return resp.status, resp.geturl(), resp.read(PAGE_BYTES).decode("utf-8", "replace")


def _http_json(url, headers=None):
    _, _, body = _http_get(url, headers=headers, limit=2_000_000)
    return json.loads(body)


def registered_domain(host):
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _reverse_ip(ip):
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(ip.split(".")))
    return ".".join(reversed(addr.exploded.replace(":", "")))


def _zone_servers(zone):
    with _cache_lock:
        if zone in _ns_cache:
            return _ns_cache[zone]
    servers = []
    parent = zone
    while parent.count(".") >= 1 and not servers:
        try:
            for ns in dns.resolver.resolve(parent, "NS", lifetime=DNS_TIMEOUT):
                for rr in dns.resolver.resolve(str(ns.target), "A", lifetime=DNS_TIMEOUT):
                    servers.append(rr.address)
        except Exception:
            pass
        parent = parent.split(".", 1)[1]
    with _cache_lock:
        _ns_cache[zone] = servers
    return servers


def _lookup_a(name, direct, zone):
    """A records for name. None means NXDOMAIN (not listed)."""
    if direct and dns is not None:
        for server in _zone_servers(zone)[:3]:
            try:
                reply = dns.query.udp(dns.message.make_query(name, "A"), server, timeout=DNS_TIMEOUT)
            except Exception:
                continue
            answers = [rr.address for rrset in reply.answer for rr in rrset if hasattr(rr, "address")]
            return answers or None
        raise OSError("no answer from %s name servers" % zone)
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(name, None, socket.AF_INET)})
    except socket.gaierror as exc:
        if exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)):
            return None
        raise


def _check_list(label, zone, direct, refused, query, codes=None):
    try:
        answers = _lookup_a("%s.%s" % (query, zone), direct, zone)
    except Exception as exc:
        return {"source": label, "status": "unavailable", "detail": str(exc)[:80]}
    if not answers:
        return {"source": label, "status": "clean"}
    if set(answers) & refused:
        return {"source": label, "status": "unavailable", "detail": "query refused"}
    meanings = [(codes or {}).get(a, a) for a in answers]
    return {"source": label, "status": "listed", "detail": ", ".join(meanings)}


def _ip_lists(ip):
    try:
        query = _reverse_ip(ip)
    except ValueError:
        return []
    results = []
    for label, zone, direct, refused in IP_LISTS:
        if ":" in ip and zone != "zen.spamhaus.org":
            continue
        codes = ZEN_CODES if zone.startswith("zen.") else None
        results.append(_check_list(label, zone, direct, refused, query, codes))
    return results


def _domain_lists(domain):
    results = []
    for label, zone, direct, refused in DOMAIN_LISTS:
        codes = DBL_CODES if zone.startswith("dbl.") else URIBL_CODES if "uribl" in zone else None
        results.append(_check_list(label, zone, direct, refused, domain, codes))
    return results


def _tor_exit(ip):
    with _cache_lock:
        fresh = time.time() - _tor_cache["at"] < TOR_LIST_MAX_AGE
    if not fresh:
        try:
            _, _, body = _http_get(TOR_LIST_URL, limit=5_000_000)
            ips = {line.strip() for line in body.splitlines() if line.strip()}
            with _cache_lock:
                _tor_cache.update(at=time.time(), ips=ips)
        except Exception as exc:
            if not _tor_cache["ips"]:
                return {"status": "unavailable", "detail": str(exc)[:80]}
    return {"status": "yes" if ip in _tor_cache["ips"] else "no"}


def _disposable_domains(state_dir):
    path = os.path.join(state_dir, "disposable_domains.txt")
    with _cache_lock:
        if time.time() - _disposable_cache["at"] < DISPOSABLE_MAX_AGE and _disposable_cache["domains"]:
            return _disposable_cache["domains"]
    body = None
    try:
        if time.time() - os.path.getmtime(path) < DISPOSABLE_MAX_AGE:
            with open(path, encoding="utf-8") as handle:
                body = handle.read()
    except OSError:
        pass
    if body is None:
        try:
            _, _, body = _http_get(DISPOSABLE_URL, limit=10_000_000)
            os.makedirs(state_dir, exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(body)
        except Exception:
            try:
                with open(path, encoding="utf-8") as handle:
                    body = handle.read()
            except OSError:
                return None
    domains = {line.strip().lower() for line in body.splitlines() if line.strip() and not line.startswith("#")}
    with _cache_lock:
        _disposable_cache.update(at=time.time(), domains=domains)
    return domains


def _mx(domain):
    if dns is None:
        return {"status": "unavailable", "detail": "dnspython not installed"}
    try:
        hosts = sorted(str(rr.exchange).rstrip(".") for rr in dns.resolver.resolve(domain, "MX", lifetime=DNS_TIMEOUT))
        return {"status": "yes", "detail": ", ".join(hosts[:3])}
    except dns.resolver.NXDOMAIN:
        return {"status": "domain does not exist"}
    except dns.resolver.NoAnswer:
        return {"status": "no"}
    except Exception as exc:
        return {"status": "unavailable", "detail": str(exc)[:80]}


def _whois_created(domain):
    try:
        out = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=HTTP_TIMEOUT,
                             stdin=subprocess.DEVNULL).stdout
    except Exception:
        return None
    match = re.search(r"(?im)^\s*(?:creation date|created(?: on)?|registered(?: on)?|registration time|domain registered)\s*[:.]+\s*(\S+)", out)
    return match.group(1) if match else None


def _registered(domain):
    try:
        data = _http_json("https://rdap.org/domain/%s" % urllib.parse.quote(domain))
        for event in data.get("events") or []:
            if event.get("eventAction") == "registration":
                return {"status": "known", "date": event.get("eventDate", "")[:10], "source": "RDAP"}
    except Exception:
        pass
    created = _whois_created(domain)
    if created:
        return {"status": "known", "date": created[:10], "source": "whois"}
    return {"status": "unavailable"}


def _front_page(domain):
    try:
        status, final_url, body = _http_get_public("https://%s/" % domain)
    except urllib.error.HTTPError as exc:
        return {"status": exc.code}
    except Exception as exc:
        return {"status": "unreachable", "detail": str(exc)[:80]}
    def meta(name):
        m = re.search(r'<meta[^>]+(?:name|property)=["\']%s["\'][^>]+content=["\']([^"\']*)' % name, body, re.I)
        return m.group(1).strip()[:200] if m else ""
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return {
        "status": status,
        "final_url": final_url,
        "title": re.sub(r"\s+", " ", title.group(1)).strip()[:150] if title else "",
        "description": meta("description") or meta("og:description"),
        "generator": meta("generator"),
    }


def _stopforumspam(ip, username, email):
    params = {"json": "", "username": username or ""}
    if ip:
        params["ip"] = ip
    if email:
        params["emailhash"] = hashlib.md5(email.strip().lower().encode()).hexdigest()
    try:
        data = _http_json("https://api.stopforumspam.org/api?" + urllib.parse.urlencode(params))
    except Exception as exc:
        return {"status": "unavailable", "detail": str(exc)[:80]}
    if not data.get("success"):
        return {"status": "unavailable", "detail": str(data.get("error", ""))[:80]}
    out = {"status": "ok"}
    for key in ("ip", "emailhash", "username"):
        field = data.get(key) or {}
        out["email" if key == "emailhash" else key] = {
            "appears": int(field.get("frequency") or 0) if field.get("appears") else 0,
            "lastseen": (field.get("lastseen") or "")[:10],
            "confidence": field.get("confidence"),
        }
    return out


def _proxycheck(ip, key):
    url = "https://proxycheck.io/v2/%s?vpn=1&asn=1&risk=1%s" % (ip, "&key=%s" % key if key else "")
    try:
        data = _http_json(url)
    except Exception as exc:
        return {"status": "unavailable", "detail": str(exc)[:80]}
    rec = data.get(ip)
    if data.get("status") not in ("ok", "warning") or not isinstance(rec, dict):
        return {"status": "unavailable", "detail": str(data.get("message", ""))[:80]}
    return {"status": "ok", "proxy": rec.get("proxy"), "type": rec.get("type"),
            "risk": rec.get("risk"), "provider": rec.get("provider")}


def _abuseipdb(ip, key):
    if not key:
        return None
    try:
        data = _http_json("https://api.abuseipdb.com/api/v2/check?maxAgeInDays=365&ipAddress=%s" % ip,
                          headers={"Key": key, "Accept": "application/json"}).get("data") or {}
    except Exception as exc:
        return {"status": "unavailable", "detail": str(exc)[:80]}
    return {"status": "ok", "score": data.get("abuseConfidenceScore"), "reports": data.get("totalReports"),
            "usage": data.get("usageType"), "last": (data.get("lastReportedAt") or "")[:10]}


def _domain_facts(domain, with_site):
    facts = {"domain": domain, "lists": _domain_lists(domain), "registered": _registered(domain)}
    if with_site:
        facts["front_page"] = _front_page(domain)
    return facts


def site_domains(text, own_host):
    found = []
    for match in DOMAIN_RE.finditer(text or ""):
        host = match.group(1).lower().rstrip(".")
        if host in COMMON_WORD_TLDS or "." not in host:
            continue
        domain = registered_domain(host)
        if domain in IGNORED_SITES or domain == registered_domain(own_host or "") or domain in found:
            continue
        found.append(domain)
    return found[:MAX_SITES]


def gather(cfg, signup):
    """Run every check in parallel. Returns a facts dict, never raises."""
    ip = (signup.get("geoip") or {}).get("ip")
    email = signup.get("email") or ""
    email_domain = email.rsplit("@", 1)[-1].lower() if "@" in email else ""
    own_host = urllib.parse.urlparse(cfg.mastodon_base_url).hostname or ""
    sites = site_domains(signup.get("invite_request"), own_host)
    disposable = _disposable_domains(cfg.state_dir) if email_domain else None
    is_disposable = None if disposable is None else (
        email_domain in disposable or registered_domain(email_domain) in disposable)
    if email_domain and email_domain not in FREE_MAIL and not is_disposable:
        base = registered_domain(email_domain)
        if base not in sites:
            sites.insert(0, base)
    sites = sites[:MAX_SITES]

    with ThreadPoolExecutor(max_workers=12, thread_name_prefix="reputation") as pool:
        jobs = {}
        if ip:
            jobs["ip_lists"] = pool.submit(_ip_lists, ip)
            jobs["tor"] = pool.submit(_tor_exit, ip)
            jobs["proxy"] = pool.submit(_proxycheck, ip, cfg.proxycheck_api_key)
            jobs["abuseipdb"] = pool.submit(_abuseipdb, ip, cfg.abuseipdb_api_key)
        jobs["sfs"] = pool.submit(_stopforumspam, ip, signup.get("username"), email)
        if email_domain:
            jobs["mx"] = pool.submit(_mx, email_domain)
            if email_domain not in FREE_MAIL and registered_domain(email_domain) not in sites:
                jobs["email_domain"] = pool.submit(_domain_facts, registered_domain(email_domain), False)
        site_jobs = [pool.submit(_domain_facts, d, True) for d in sites]
        facts = {}
        for name, job in jobs.items():
            try:
                facts[name] = job.result(timeout=60)
            except Exception as exc:
                facts[name] = {"status": "unavailable", "detail": str(exc)[:80]}
        facts["sites"] = []
        for job in site_jobs:
            try:
                facts["sites"].append(job.result(timeout=60))
            except Exception:
                pass

    facts["ip"] = ip
    if email_domain:
        facts["email"] = {
            "domain": email_domain,
            "free_mail": email_domain in FREE_MAIL,
            "disposable": is_disposable,
            "mx": facts.pop("mx", None),
            "domain_facts": facts.pop("email_domain", None),
        }
    return facts


def _fi_date(value):
    try:
        d = datetime.strptime(value[:10], "%Y-%m-%d")
        return "%d.%d.%d" % (d.day, d.month, d.year)
    except (ValueError, TypeError):
        return value or "unknown"


def _lists_text(results):
    listed = ["%s (%s)" % (r["source"], r.get("detail", "")) for r in results if r["status"] == "listed"]
    clean = [r["source"] for r in results if r["status"] == "clean"]
    down = [r["source"] for r in results if r["status"] == "unavailable"]
    parts = []
    if listed:
        parts.append("listed on " + ", ".join(listed))
    if clean:
        parts.append("not listed on " + ", ".join(clean))
    if down:
        parts.append("could not check " + ", ".join(down))
    return "; ".join(parts) or "no lists checked"


def _domain_text(d):
    reg = d.get("registered") or {}
    when = "registered %s (%s)" % (_fi_date(reg.get("date")), reg.get("source")) if reg.get("status") == "known" \
        else "registration date unknown"
    text = "%s: %s; %s" % (d["domain"], when, _lists_text(d.get("lists") or []))
    page = d.get("front_page")
    if page:
        if isinstance(page.get("status"), int) and page["status"] < 400:
            text += "; front page HTTP %s at %s, title %r, description %r%s" % (
                page["status"], page.get("final_url"), page.get("title"), page.get("description"),
                ", generator %r" % page["generator"] if page.get("generator") else "")
        else:
            text += "; front page %s %s" % (page.get("status"), page.get("detail", ""))
    return text


def as_prompt(facts):
    """Plain-text block of the facts for the model."""
    lines = []
    if facts.get("ip"):
        lines.append("IP %s blocklists: %s" % (facts["ip"], _lists_text(facts.get("ip_lists") or [])))
        tor = facts.get("tor") or {}
        lines.append("IP Tor exit (Tor Project list): %s" % tor.get("status", "unavailable"))
        proxy = facts.get("proxy") or {}
        if proxy.get("status") == "ok":
            lines.append("IP proxycheck.io: proxy=%s type=%s risk=%s provider=%s" % (
                proxy.get("proxy"), proxy.get("type"), proxy.get("risk"), proxy.get("provider")))
        else:
            lines.append("IP proxycheck.io: unavailable %s" % proxy.get("detail", ""))
        abuse = facts.get("abuseipdb")
        if abuse and abuse.get("status") == "ok":
            lines.append("IP AbuseIPDB: confidence %s%%, %s reports, usage %s, last report %s" % (
                abuse.get("score"), abuse.get("reports"), abuse.get("usage"), abuse.get("last") or "never"))
        elif abuse:
            lines.append("IP AbuseIPDB: unavailable %s" % abuse.get("detail", ""))
    sfs = facts.get("sfs") or {}
    if sfs.get("status") == "ok":
        bits = []
        for key in ("ip", "email", "username"):
            rec = sfs.get(key) or {}
            if key == "ip" and not facts.get("ip"):
                continue
            seen = "%s reports" % rec.get("appears", 0)
            if rec.get("appears"):
                seen += ", last %s, confidence %s%%" % (rec.get("lastseen"), rec.get("confidence"))
            bits.append("%s %s" % (key, seen))
        lines.append("StopForumSpam (spam signups seen on other sites): " + "; ".join(bits))
    else:
        lines.append("StopForumSpam: unavailable %s" % sfs.get("detail", ""))
    email = facts.get("email")
    if email:
        mx = email.get("mx") or {}
        lines.append("Email domain %s: free mail provider=%s, disposable=%s, MX=%s %s" % (
            email["domain"], email["free_mail"],
            "unknown" if email["disposable"] is None else email["disposable"],
            mx.get("status", "unknown"), mx.get("detail", "")))
        if email.get("domain_facts"):
            lines.append("Email domain " + _domain_text(email["domain_facts"]))
    for site in facts.get("sites") or []:
        lines.append("Website " + _domain_text(site))
    return "\n".join(lines)


def summary(facts):
    """Short (label, text) lines for the Matrix message, from facts only."""
    out = []
    if facts.get("ip"):
        results = facts.get("ip_lists") or []
        abuse = [r for r in results if r["status"] == "listed" and "not abuse" not in r.get("detail", "")]
        policy = [r for r in results if r["status"] == "listed" and "not abuse" in r.get("detail", "")]
        down = [r for r in results if r["status"] == "unavailable"]
        checked = len(results) - len(down)
        text = "listed on " + ", ".join(r["source"] for r in abuse) if abuse else \
            "on no blocklist (%s checked)" % checked
        if policy:
            text += ", home/mobile range"
        tor = (facts.get("tor") or {}).get("status")
        if tor == "yes":
            text += ", Tor exit"
        proxy = facts.get("proxy") or {}
        if proxy.get("status") == "ok":
            text += ", %s" % ("%s (risk %s)" % (proxy.get("type") or "proxy", proxy.get("risk"))
                              if proxy.get("proxy") == "yes" else "no VPN or proxy")
        abuseipdb = facts.get("abuseipdb")
        if abuseipdb and abuseipdb.get("status") == "ok":
            text += ", AbuseIPDB %s%% (%s reports)" % (abuseipdb.get("score"), abuseipdb.get("reports"))
        out.append(("IP checks", text))
    sfs = facts.get("sfs") or {}
    if sfs.get("status") == "ok":
        hits = ["%s %sx" % (k, (sfs.get(k) or {}).get("appears")) for k in ("ip", "email", "username")
                if (sfs.get(k) or {}).get("appears")]
        out.append(("StopForumSpam", ", ".join(hits) if hits else "no reports"))
    email = facts.get("email")
    if email:
        bits = []
        if email["disposable"]:
            bits.append("disposable")
        elif email["free_mail"]:
            bits.append("free mail")
        mx = (email.get("mx") or {}).get("status")
        if mx and mx != "yes" and mx != "unavailable":
            bits.append("MX: %s" % mx)
        df = email.get("domain_facts")
        if df:
            bits.append(_short_domain(df))
        out.append(("Email domain", "%s%s" % (email["domain"], ", " + ", ".join(bits) if bits else "")))
    for site in facts.get("sites") or []:
        out.append(("Website", "%s, %s" % (site["domain"], _short_domain(site))))
    return out


def _short_domain(d):
    reg = d.get("registered") or {}
    bits = ["registered %s" % _fi_date(reg["date"]) if reg.get("status") == "known" else "age unknown"]
    listed = [r["source"] for r in d.get("lists") or [] if r["status"] == "listed" and "not abuse" not in r.get("detail", "")]
    bits.append("listed on " + ", ".join(listed) if listed else "on no blocklist")
    page = d.get("front_page")
    if page and not (isinstance(page.get("status"), int) and page["status"] < 400):
        bits.append("site %s" % page.get("status"))
    return ", ".join(bits)
