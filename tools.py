"""Recon tool wrappers. Each runs one binary with fixed flags and returns parsed results.

Commands are argument lists (never a shell string) with a hard timeout.
Raw output is saved to the run directory; only parsed fields go back to the agent.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

TIMEOUT = 300
WORDLIST = Path(__file__).parent / "wordlist.txt"


def _bin(name):
    """Find a system binary, skipping this project's .venv: the Python httpx library
    installs an `httpx` command there that would shadow ProjectDiscovery's httpx."""
    path = os.pathsep.join(p for p in os.environ.get("PATH", "").split(os.pathsep) if not p.startswith(sys.prefix))
    found = shutil.which(name, path=path)
    if not found:
        raise RuntimeError(f"{name} not found on PATH (brew install {name})")
    return found


def _run(cmd, out_file):
    proc = subprocess.run([_bin(cmd[0]), *cmd[1:]], capture_output=True, text=True, timeout=TIMEOUT,
                          stdin=subprocess.DEVNULL, start_new_session=True)  # no access to our terminal
    if proc.returncode != 0 and not out_file.exists():
        raise RuntimeError(f"{cmd[0]} failed: {(proc.stderr or proc.stdout).strip()[:200]}")
    return out_file.read_text() if out_file.exists() else ""


def _jsonl(text):
    return [json.loads(line) for line in text.splitlines() if line.startswith("{")]


def nmap_scan(host, ports, out_dir):
    out = out_dir / "nmap.xml"
    port_args = ["-p", ",".join(map(str, ports))] if ports else []  # no ports = nmap's top 1000
    xml = _run(["nmap", "-sT", "-sV", "--version-light", "-Pn", "-n", *port_args, "-oX", str(out), host], out)
    ports = []
    for p in ET.fromstring(xml).iter("port"):
        s = p.find("service")
        service = " ".join(filter(None, [s.get("name"), s.get("product"), s.get("version")])) if s is not None else ""
        ports.append({"port": int(p.get("portid")), "state": p.find("state").get("state"), "service": service})
    return {"ports": ports}


def httpx_probe(urls, out_dir):
    out, targets = out_dir / "httpx.jsonl", out_dir / "httpx-targets.txt"
    targets.write_text("\n".join(urls))
    rows = _jsonl(_run(["httpx", "-l", str(targets), "-j", "-sc", "-title", "-td", "-server",
                        "-fr", "-silent", "-rl", "10", "-o", str(out)], out))
    return {"web": [{"url": r.get("url"), "status": r.get("status_code"), "title": r.get("title", ""),
                     "server": r.get("webserver", ""), "tech": r.get("tech", [])} for r in rows]}


def katana_crawl(url, out_dir):
    out = out_dir / "katana.jsonl"
    origin = "/".join(url.split("/")[:3])  # e.g. http://127.0.0.1:3000; never crawl off-origin
    rows = _jsonl(_run(["katana", "-u", url, "-d", "2", "-jc", "-cs", "^" + re.escape(origin), "-rl", "20",
                        "-ct", "60s", "-ef", "png,jpg,gif,svg,ico,css,woff,woff2,ttf",
                        "-j", "-silent", "-o", str(out)], out))
    found = {r["request"]["endpoint"] for r in rows if r.get("request", {}).get("endpoint")}
    return {
        # keep only this origin, and drop junk "URLs" decoded out of minified JS (e.g. /%60+_%28i...)
        "endpoints": sorted(e for e in found if e.startswith(origin) and "%" not in e.split("?")[0]),
        "pages": {r["request"]["endpoint"]: r["response"]["body"] for r in rows
                  if r.get("response", {}).get("body")},
    }


def ffuf_fuzz(url, out_dir):
    out = out_dir / "ffuf.json"
    text = _run(["ffuf", "-u", url.rstrip("/") + "/FUZZ", "-w", str(WORDLIST), "-ac",
                 "-mc", "200,204,301,302,307,401,403", "-rate", "50", "-maxtime", "60",
                 "-of", "json", "-o", str(out), "-s"], out)
    results = json.loads(text).get("results", []) if text else []
    return {"paths": [{"path": "/" + r["input"]["FUZZ"], "status": r["status"]} for r in results]}


def nuclei_scan(url, tags, out_dir):
    out = out_dir / "nuclei.jsonl"
    rows = _jsonl(_run(["nuclei", "-u", url, "-tags", ",".join(tags),
                        "-etags", "dos,intrusive,fuzz,bruteforce",  # never run attack-style templates
                        "-ni",                                      # no out-of-band callbacks to the internet
                        "-duc", "-rl", "50", "-timeout", "10", "-j", "-silent", "-nc", "-o", str(out)], out))
    vulns = {}
    for r in rows:  # one entry per template (e.g. missing-headers matches many times)
        vulns.setdefault(r["template-id"], {"id": r["template-id"], "severity": r["info"]["severity"],
                                            "name": r["info"]["name"], "at": r.get("matched-at", "")})
    order = ["critical", "high", "medium", "low", "info"]
    return {"vulns": sorted(vulns.values(), key=lambda v: order.index(v["severity"]) if v["severity"] in order else 9)}


TOOLS = {"nmap_scan": nmap_scan, "httpx_probe": httpx_probe, "katana_crawl": katana_crawl,
         "ffuf_fuzz": ffuf_fuzz, "nuclei_scan": nuclei_scan}
