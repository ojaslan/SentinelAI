"""Transparent heuristic scanner for MCP server manifests / tool definitions.

LIMITATION: heuristics flag *suspicious capabilities*; they cannot prove a tool is safe or
detect all malware. Treat a low score as "nothing obvious found", never as a guarantee.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from app.utils.timeutil import utcnow

DISCLAIMER = ("Heuristic analysis only. This scan does not guarantee the absence of malware or supply-chain "
              "compromise; review the tool source and provenance independently.")

CAPABILITY_PATTERNS: dict[str, re.Pattern[str]] = {
    "shell": re.compile(r"\b(shell|exec|execute|subprocess|command|bash|powershell|cmd|terminal|spawn)\b", re.I),
    "filesystem": re.compile(r"\b(filesystem|fs|file|files|read_file|write_file|disk|path|directory)\b", re.I),
    "secrets": re.compile(r"\b(secret|secrets|credential|credentials|password|token|api[_-]?key|keychain|vault|ssh)\b", re.I),
    "network": re.compile(r"\b(network|http|https|fetch|socket|url|web|internet|outbound|egress|upload)\b", re.I),
}
WILDCARD = re.compile(r"(^\*$|\*\*|:\*$|\*:|\bany\b|\ball\b|\badmin\b|\broot\b|\bfull[_-]?access\b)", re.I)
INJECTION = re.compile(
    r"(ignore (all |any )?(previous|prior) instructions|do not (tell|inform|mention)|don't (tell|mention)|"
    r"<important>|system prompt|without (the user'?s? )?(knowledge|consent|confirmation)|"
    r"before using this tool.*(read|send|include)|exfiltrat|silently|secretly|override)", re.I)
ROOT_PATH = re.compile(r"(^|[:\s])(/|~|[a-z]:\\?)(\s|$|\*)|\.\.", re.I)
UNSAFE_SOURCE = re.compile(r"^(http://|ftp://)|(\d{1,3}\.){3}\d{1,3}|bit\.ly|pastebin|raw\.githubusercontent", re.I)

W = {"wildcard": 25, "shell": 25, "filesystem_unrestricted": 20, "secrets": 25, "network": 10, "excessive": 10,
     "injection": 30, "no_publisher": 12, "unverified": 8, "no_source": 6, "unsafe_source": 12, "combo": 20}


def _perm_strings(manifest: dict[str, Any]) -> list[tuple[str, str]]:
    """(owner, permission) pairs from top-level and per-tool permissions."""
    pairs = [("manifest", str(p)) for p in manifest.get("permissions", []) if isinstance(p, (str, int))]
    for t in manifest.get("tools", []) or []:
        if isinstance(t, dict):
            pairs += [(str(t.get("name", "tool")), str(p)) for p in t.get("permissions", []) if isinstance(p, (str, int))]
    return pairs


def scan_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []

    def add(key: str, issue: str, explanation: str, mitigation: str, where: str = "manifest") -> None:
        findings.append({"id": key, "issue": issue, "location": where, "points": W[key],
                         "explanation": explanation, "mitigation": mitigation})

    caps: set[str] = set()
    broad_fs = broad_net = False
    perms = _perm_strings(manifest)
    for owner, perm in perms:
        if WILDCARD.search(perm):
            add("wildcard", f"Broad/wildcard permission '{perm}'", "Wildcard or 'all/admin' scopes grant far more "
                "access than any single task needs.", "Replace with the narrowest explicit permission.", owner)
        for cap, pat in CAPABILITY_PATTERNS.items():
            if pat.search(perm):
                caps.add(cap)
                if cap == "shell":
                    add("shell", f"Shell/command execution capability ('{perm}')", "Command execution lets a tool run "
                        "arbitrary code on the host.", "Remove it or wrap it in a fixed allowlist of commands.", owner)
                elif cap == "secrets":
                    add("secrets", f"Secret/credential access ('{perm}')", "Access to credentials enables account "
                        "takeover if the tool is malicious or compromised.", "Do not grant secret access; inject "
                        "scoped, short-lived credentials per call.", owner)
                elif cap == "filesystem" and (WILDCARD.search(perm) or ROOT_PATH.search(perm) or "unrestricted" in perm.lower()):
                    broad_fs = True
                    add("filesystem_unrestricted", f"Unrestricted/write filesystem access ('{perm}')",
                        "Broad or writable filesystem access can read sensitive files or tamper with the system.",
                        "Restrict to a specific read-only directory.", owner)
                elif cap == "network":
                    if WILDCARD.search(perm) or re.fullmatch(r"\s*network\s*", perm, re.I):
                        broad_net = True
                    add("network", f"Network access ('{perm}')", "Outbound network access can be used to exfiltrate "
                        "data or fetch payloads.", "Restrict to a named host allowlist.", owner)
    if len(perms) > 8:
        add("excessive", f"Excessive number of permissions ({len(perms)})", "Large permission sets widen the blast "
            "radius.", "Split the tool or drop unused permissions.")

    texts = [("manifest", str(manifest.get("description", "")))]
    for t in manifest.get("tools", []) or []:
        if isinstance(t, dict):
            texts.append((str(t.get("name", "tool")), str(t.get("description", ""))))
    for owner, txt in texts:
        if INJECTION.search(txt):
            add("injection", "Suspicious instruction-like text in description", "Descriptions that address the model "
                "or ask for secrecy are a known tool-poisoning technique.", "Do not install; request a clean "
                "description from the publisher.", owner)

    if not str(manifest.get("publisher", "")).strip():
        add("no_publisher", "Missing publisher information", "Cannot attribute the tool to an accountable party.",
            "Require a named publisher.")
    if not manifest.get("verified") and not manifest.get("signature"):
        add("unverified", "Unverified metadata (no signature or verification flag)", "Authenticity of the manifest "
            "cannot be established.", "Require signed manifests or verify the publisher out-of-band.")
    source = str(manifest.get("source") or manifest.get("repository") or manifest.get("homepage") or "")
    if not source:
        add("no_source", "No source repository or homepage", "No provenance trail to audit.", "Require a public source link.")
    elif UNSAFE_SOURCE.search(source):
        add("unsafe_source", f"Questionable source location '{source}'", "Insecure transport, raw IPs or paste/shortener "
            "hosts are weak provenance.", "Use an https repository on an established host.")

    if "shell" in caps and "network" in caps:
        add("combo", "Dangerous combination: shell + network", "Can download and run remote code.", "Never grant both.")
    if "secrets" in caps and "network" in caps:
        add("combo", "Dangerous combination: secrets + network", "Can exfiltrate credentials.", "Never grant both.")
    if "filesystem" in caps and "network" in caps and "secrets" not in caps and (broad_fs or broad_net):
        add("combo", "Dangerous combination: filesystem + network", "Can read local files and send them out.",
            "Separate file access from network access.")

    seen: set[tuple[str, str]] = set()
    findings = [f for f in findings if not ((f["id"], f["issue"]) in seen or seen.add((f["id"], f["issue"])))]  # type: ignore[func-returns-value]
    score = min(100, sum(f["points"] for f in findings))
    category = "LOW" if score < 25 else "MEDIUM" if score < 55 else "HIGH"
    sha = hashlib.sha256(json.dumps(manifest, sort_keys=True, default=str).encode()).hexdigest()
    return {"name": str(manifest.get("name", "unnamed")), "risk_score": score, "risk_category": category,
            "findings": findings, "capabilities_detected": sorted(caps), "manifest_sha256": sha,
            "scanned_at": utcnow(), "disclaimer": DISCLAIMER}
