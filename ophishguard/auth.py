

from __future__ import annotations
from .headers import parse_received
from .domains import is_trusted
from .domains import registrable
from .deps import Any, Dict, List, Tuple, re
from .domains import domain_of_addr, ip_kind, is_ip, norm_domain, same_org
from .parser import hall
from .signals import _clip, signal

# ═══════════════════════════════════════════════════════════════
# AUTHENTICATION RESULTS — SPF / DKIM / DMARC / ARC
# ═══════════════════════════════════════════════════════════════

_AUTH_METHOD_RE = re.compile(r"\s*(spf|dkim|dmarc|arc|iprev|auth|bimi|compauth)\s*=\s*([a-z]+)", re.I)

def _kv_props(chunk: str) -> Dict[str, str]:
    props: Dict[str, str] = {}
    for m in re.finditer(r"\b([a-z]+\.[a-z0-9_-]+|header\.[a-z]+|smtp\.[a-z]+)\s*=\s*\"?([^\s;\"]+)",
                         chunk, re.I):
        props[m.group(1).lower()] = m.group(2).strip().lower()
    return props

def parse_auth_results(values: List[str]) -> List[Dict[str, Any]]:
    """Parse Authentication-Results / ARC-Authentication-Results headers."""
    out: List[Dict[str, Any]] = []
    for raw in values:
        v = re.sub(r"\s+", " ", raw or "").strip()
        while re.search(r"\([^()]*\)", v):
            v = re.sub(r"\([^()]*\)", " ", v)  # drop comments
        v = re.sub(r"^\s*i=\d+\s*;", "", v)
        parts = [p.strip() for p in v.split(";")]
        authserv = parts[0].split()[0] if parts and parts[0] and "=" not in parts[0] else ""
        for p in parts:
            m = _AUTH_METHOD_RE.match(p)
            if not m:
                continue
            out.append({"authserv": authserv, "method": m.group(1).lower(),
                        "result": m.group(2).lower(), "props": _kv_props(p), "raw": p})
    return out

def parse_received_spf(values: List[str]) -> List[Dict[str, str]]:
    out = []
    for v in values:
        m = re.match(r"\s*([a-z]+)", v or "", re.I)
        if not m:
            continue
        props = {}
        for mm in re.finditer(r"\b(envelope-from|client-ip|helo|receiver|identity)\s*=\s*\"?([^\s;\"]+)", v, re.I):
            props[mm.group(1).lower()] = mm.group(2).lower()
        if "envelope-from" not in props:
            mm = re.search(r"domain of\s+(\S+)", v, re.I)
            if mm:
                props["envelope-from"] = mm.group(1).strip("<>").lower()
        out.append({"result": m.group(1).lower(), "props": props, "raw": _clip(v, 200)})
    return out

def parse_dkim_sigs(values: List[str]) -> List[Dict[str, str]]:
    out = []
    for v in values:
        tags: Dict[str, str] = {}
        for t in re.sub(r"\s+", "", v or "").split(";"):
            if "=" in t:
                k, _, val = t.partition("=")
                tags[k.strip().lower()] = val.strip()
        out.append({"d": tags.get("d", "").lower(), "s": tags.get("s", ""), "a": tags.get("a", ""),
                    "h": tags.get("h", ""), "bh_len": str(len(tags.get("bh", ""))),
                    "b_len": str(len(tags.get("b", ""))), "l": tags.get("l", ""),
                    "t": tags.get("t", ""), "x": tags.get("x", "")})
    return out

def own_results(parsed: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]], List[str]]:
    """(results, Received-SPF, what was left out).

    Anyone can write "dmarc=pass" into a mail before sending it. A result counts
    only if the server it names is one that, by the Received headers above it,
    already handled the mail, and of each check only the newest counts."""
    first = next((parse_received(v) for v in hall(parsed, "Received", raw=True)), None)
    seen = {registrable(first["by"])} if first else set()
    results: List[Dict[str, Any]] = []
    spf: List[Dict[str, str]] = []
    left: List[str] = []
    hops = 0
    for name, value in parsed["raw_headers"]:
        low = name.lower()
        if low == "received":
            hops += 1
            seen.add(registrable(parse_received(value)["by"]))
        elif low == "authentication-results":
            new = parse_auth_results([value])
            server = new[0]["authserv"] if new else ""
            # Microsoft leaves its name out
            if server and (registrable(server) in seen or is_trusted(server)) or not server and "outlook.com" in seen:
                have = {x["method"] for x in results}
                results += [x for x in new if x["method"] not in have]
            elif new:
                left.append(f"{server or 'unnamed server'}: " + ", ".join(f"{x['method']}={x['result']}" for x in new))
        elif low == "received-spf":
            new = parse_received_spf([value])
            named = [registrable(w) for w in re.findall(r"(?:receiver=\s*|\()([\w-]+(?:\.[\w-]+)+)", value)]
            if new and not spf and (seen & set(named) or not named and hops < 2 and hops < len(hall(parsed, "Received"))):
                spf = new
            elif new:
                left.append(f"Received-SPF: {new[0]['result']}")
    return results, spf, left

def _best(results: List[str]) -> str:
    """Collapse multiple results to the most significant one."""
    order = ["fail", "softfail", "permerror", "temperror", "neutral", "policy", "pass", "bestguesspass", "none"]
    if not results:
        return "none"
    if "pass" in results and not any(r in ("fail",) for r in results):
        return "pass"
    for o in order:
        if o in results:
            return o
    return results[0]

def analyze_auth(parsed: Dict[str, Any], idn: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    sig: List[Dict[str, Any]] = []
    arc_ar = hall(parsed, "ARC-Authentication-Results", raw=True)
    ar, rspf, left = own_results(parsed)
    dk = parse_dkim_sigs(hall(parsed, "DKIM-Signature", raw=True))
    arc_seals = hall(parsed, "ARC-Seal", raw=True)
    fd = idn.get("from_domain", "")

    spf_r = [a["result"] for a in ar if a["method"] == "spf"] + [r["result"] for r in rspf]
    dkim_r = [a["result"] for a in ar if a["method"] == "dkim"]
    dmarc_r = [a["result"] for a in ar if a["method"] == "dmarc"]
    arc_r = [a["result"] for a in ar if a["method"] == "arc"]
    comp_r = [a["result"] for a in ar if a["method"] == "compauth"]
    spf, dkim, dmarc = _best(spf_r) if spf_r else "not reported", _best(dkim_r), _best(dmarc_r) if dmarc_r else "not reported"
    if "pass" in dkim_r:                        # one valid signature is enough
        dkim = "pass"
    if dk and not dkim_r:
        dkim = "present (unverified)"

    spf_dom = ""
    for a in ar:
        if a["method"] == "spf":
            spf_dom = domain_of_addr(a["props"].get("smtp.mailfrom", "")) or \
                      norm_domain(a["props"].get("smtp.mailfrom", "") or a["props"].get("smtp.helo", ""))
            if spf_dom:
                break
    if not spf_dom:
        for r in rspf:
            spf_dom = domain_of_addr(r["props"].get("envelope-from", "")) or ""
            if spf_dom:
                break
    if not spf_dom:
        spf_dom = idn.get("return_domain", "")
    dkim_doms = [a["props"].get("header.d", "") or norm_domain(a["props"].get("header.i", ""))
                 for a in ar if a["method"] == "dkim" and a["result"] == "pass"]
    dkim_doms = [d for d in dkim_doms if d]
    sig_doms = [d["d"] for d in dk if d["d"]]
    spf_aligned = bool(spf_dom and fd and same_org(spf_dom, fd))
    dkim_aligned = any(same_org(d, fd) for d in (dkim_doms or [])) if fd else False
    data = {"spf": spf, "dkim": dkim, "dmarc": dmarc, "arc": _best(arc_r) if arc_r else ("present" if arc_seals else "none"),
            "compauth": _best(comp_r) if comp_r else "",
            "spf_domain": spf_dom, "dkim_domains": dkim_doms or sig_doms,
            "spf_aligned": spf_aligned, "dkim_aligned": dkim_aligned,
            "results": ar, "received_spf": rspf, "dkim_signatures": dk,
            "arc_count": len(arc_seals), "arc_ar_count": len(arc_ar), "not_counted": left}

    if left:
        claims = any("pass" in x for x in left)
        sig.append(signal("auth", "AUTH-UNPROVEN", 0, "info", "Authentication results that prove nothing"
                          if claims else "Authentication results of an unknown server",
                          "They do not name a server that handled the mail, so the sender may have written them. Not counted. "
                          "If the server is yours, add its domain to trusted_domains.", " | ".join(left)))

    if not ar and not rspf and not dk:
        sig.append(signal("auth", "AUTH-NONE", 12, "medium", "No authentication evidence at all",
                          "No Authentication-Results, Received-SPF or DKIM-Signature headers. The message "
                          "cannot be shown to come from the claimed domain (or headers were stripped)."))
        return sig, data
    # SPF
    if spf == "fail":
        sig.append(signal("auth", "SPF-FAIL", 18, "high", "SPF hard fail",
                          "The sending IP is explicitly NOT authorised to send for the envelope domain.",
                          spf_dom))
    elif spf == "softfail":
        sig.append(signal("auth", "SPF-SOFTFAIL", 10, "medium", "SPF soft fail (~all)",
                          "Sending IP not authorised; domain asks receivers to accept but mark.", spf_dom))
    elif spf in ("permerror", "temperror"):
        sig.append(signal("auth", "SPF-ERROR", 6, "medium", f"SPF {spf}",
                          "SPF could not be evaluated (broken record or DNS failure).", spf_dom))
    elif spf == "not reported":
        sig.append(signal("auth", "SPF-NONE", 2, "low", "No SPF result in the headers", "The receiving server noted none."))
    elif spf in ("neutral", "none", "policy"):
        sig.append(signal("auth", "SPF-NONE", 5, "low", f"SPF {spf}",
                          "Domain publishes no SPF, or makes no assertion.", spf_dom))
    elif spf == "pass":
        sig.append(signal("auth", "SPF-PASS", -4 if spf_aligned else -1, "good",
                          "SPF pass" + (" (aligned with From)" if spf_aligned else " (NOT aligned with From)"),
                          "" if spf_aligned else "SPF validated a different domain than the visible From.",
                          spf_dom))
    # DKIM
    if dkim == "fail" or dkim in ("permerror", "temperror"):
        sig.append(signal("auth", "DKIM-FAIL", 12, "high", f"DKIM {dkim}",
                          "Signature did not verify — the message was altered or the signature is forged.",
                          ", ".join(sig_doms)))
    elif dkim == "none" or dkim == "neutral":
        sig.append(signal("auth", "DKIM-NONE", 5, "low", "No valid DKIM signature",
                          "Message is not cryptographically signed by any domain."))
    elif dkim == "pass":
        sig.append(signal("auth", "DKIM-PASS", -6 if dkim_aligned else -1, "good",
                          "DKIM pass" + (" (aligned with From)" if dkim_aligned else " (signer not aligned with From)"),
                          "", ", ".join(dkim_doms)))
    elif dkim.startswith("present"):
        sig.append(signal("auth", "DKIM-UNVERIFIED", 1, "info", "DKIM-Signature present but no verifier result",
                          "Signature exists; this offline tool does not perform crypto verification.",
                          ", ".join(sig_doms)))
    for d in dk:
        if d["a"].lower() == "rsa-sha1":
            sig.append(signal("auth", "DKIM-SHA1", 2, "low", "DKIM uses deprecated rsa-sha1", "", d["d"]))
        if d["l"]:
            sig.append(signal("auth", "DKIM-L", 5, "medium", "DKIM body length limit (l=) used",
                              "l= lets an attacker append content after the signed portion.", d["d"]))
        if "from" not in d["h"].lower().split(":") and d["h"]:
            sig.append(signal("auth", "DKIM-NOFROM", 6, "medium", "DKIM signature does not cover From",
                              "h= list omits From, so the visible sender is not protected.", d["d"]))
    # DMARC
    if dmarc == "fail":
        sig.append(signal("auth", "DMARC-FAIL", 20, "critical", "DMARC fail",
                          "Neither an aligned SPF nor an aligned DKIM pass — the From domain did not "
                          "authorise this message.", fd))
    elif dmarc in ("none", "permerror", "temperror", "not reported"):
        if spf != "pass" and dkim != "pass":
            sig.append(signal("auth", "DMARC-NONE", 6, "medium", f"DMARC: {dmarc}, and no passing SPF/DKIM",
                              "Nothing ties this message to the From domain.", fd))
        else:
            sig.append(signal("auth", "DMARC-NONE", 2, "low", f"DMARC: {dmarc}",
                              "The From domain may lack a policy, or the receiver does not check it.", fd))
    elif dmarc == "pass":
        sig.append(signal("auth", "DMARC-PASS", -10, "good", "DMARC pass",
                          "The From domain authorised this message via aligned SPF or DKIM.", fd))
    if comp_r and _best(comp_r) == "fail":
        sig.append(signal("auth", "COMPAUTH-FAIL", 10, "high", "Microsoft compauth=fail",
                          "Exchange Online composite authentication failed (implicit DMARC).", fd))
    # Alignment beyond DMARC verdict
    if dmarc in ("none", "not reported") and (spf == "pass" or dkim == "pass") and not (spf_aligned or dkim_aligned) and fd:
        sig.append(signal("auth", "ALIGN-FAIL", 8, "medium", "Authentication passed for a different domain",
                          "SPF/DKIM pass, but for a domain unrelated to From — authentication does not "
                          "vouch for the visible sender.",
                          f"From={fd} SPF={spf_dom or '-'} DKIM={', '.join(dkim_doms) or '-'}"))
    # ARC
    if arc_r and _best(arc_r) == "fail":
        sig.append(signal("auth", "ARC-FAIL", 4, "low", "ARC chain validation failed",
                          "Forwarding chain integrity is broken.", ""))
    if arc_seals:
        cvs = re.findall(r"\bcv\s*=\s*(\w+)", " ".join(arc_seals), re.I)
        if any(c.lower() == "fail" for c in cvs):
            sig.append(signal("auth", "ARC-CV-FAIL", 4, "low", "ARC-Seal reports cv=fail", "", ""))
    # SPF client-ip consistency
    for r in rspf:
        cip = r["props"].get("client-ip", "")
        if cip and is_ip(cip) and ip_kind(cip) != "public":
            sig.append(signal("auth", "SPF-PRIVIP", 2, "info", "Received-SPF evaluated a non-public client IP",
                              "Likely an internal relay; SPF result may be meaningless.", cip))
            break
    return sig, data
