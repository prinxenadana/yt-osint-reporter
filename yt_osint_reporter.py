#!/usr/bin/env python3
"""
yt_channel_report.py — Scrape a YouTube channel's videos, extract tools mentioned
in transcripts, and produce a PDF report with one-line explanations.

Usage:
  python yt_channel_report.py <channel_url_or_handle> [max_videos] [output.pdf]

How tool extraction works:
  1. Known-tool dictionary match (names/aliases found in transcript/description).
  2. Contextual pattern mining: sentences containing the word "tool" —
     the capitalized token nearest to "tool" is captured as a candidate.
Results are deduped; each tool gets a one-line explanation (dictionary blurb
or the sentence where it was mentioned).
"""

import json
import re
import sys
import tempfile
import urllib.request
from collections import defaultdict
from pathlib import Path

import yt_dlp
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from youtube_transcript_api import YouTubeTranscriptApi

INVIDIOUS = "https://yt.chocolatemoo53.com"  # working mirror; swap if it dies


def _get(url: str, timeout: int = 25):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def vtt_to_plain(vtt: str) -> str:
    lines, seen = [], set()
    for line in vtt.splitlines():
        line = line.strip()
        if not line or "-->" in line or line.startswith(("WEBVTT", "Kind:", "Language:", "NOTE")):
            continue
        line = re.sub(r"<[^>]+>", "", line)
        if line in seen:
            continue
        seen.add(line)
        lines.append(line)
    return " ".join(lines)

def latin(s: str) -> str:
    """Make text safe for fpdf core fonts (latin-1)."""
    repl = {"\u2014": "-", "\u2013": "-", "\u2018": "'", "\u2019": "'",
            "\u201c": '"', "\u201d": '"', "\u2026": "...", "\u2022": "-",
            "\u2705": "[ok]", "\u26a0": "[!]", "\U0001f680": "", "\u27a1": "->"}
    for k, v in repl.items():
        s = s.replace(k, v)
    s = s.encode("latin-1", "replace").decode("latin-1")
    # break long unbreakable tokens (URLs etc.) so fpdf can wrap them
    return " ".join(w if len(w) <= 60 else " ".join(w[i:i+60] for i in range(0, len(w), 60))
                    for w in s.split())

# ---------------------------------------------------------------- dictionary
KNOWN_TOOLS = {
    "maltego": "Link-analysis OSINT GUI for visualizing relationships between entities.",
    "shodan": "Search engine for internet-exposed devices, ports, banners and services.",
    "censys": "Search engine over internet-wide scan data (hosts, certs, domains).",
    "theharvester": "theHarvester — harvests emails, subdomains and hosts from public sources.",
    "maigret": "Username enumeration across 3000+ websites to build a person's dossier.",
    "holehe": "Checks if an email is registered on 120+ sites via password-reset flows.",
    "sherlock": "Username search across hundreds of social networks.",
    "nmap": "Network mapper for port/service/host discovery and scripting scans.",
    "recon-ng": "Modular web-recon framework with an OSINT-geared marketplace.",
    "spiderfoot": "Automated OSINT collection engine with 200+ data source integrations.",
    "amass": "OWASP Amass — in-depth subdomain enumeration and attack-surface mapping.",
    "subfinder": "Fast passive subdomain discovery via certificate and DNS sources.",
    "httpx": "Fast HTTP prober to check which hosts are alive and fingerprint them.",
    "nuclei": "Template-driven vulnerability scanner for known CVEs and misconfigs.",
    "nuclei": "Template-driven vulnerability scanner for known CVEs and misconfigs.",
    "exiftool": "Reads/writes file metadata (EXIF, GPS, author) for image forensics.",
    "metagoofil": "Extracts metadata from public documents to reveal authors and paths.",
    "ghunt": "Digs into Google account data from an email (photos, IDs, services).",
    "blackbird": "Fast email/username account finder across many sites.",
    "geopy": "Python geocoding library used for address-to-coordinate lookups.",
    "wayback machine": "Internet Archive — retrieves deleted or historical web pages.",
    "google dorks": "Advanced Google operators to surface indexed but hidden info.",
    "ghunt": "Digs into Google account data from an email (photos, IDs, services).",
    "haveibeenpwned": "Breach database to check if an email appeared in leaks.",
    "dehashing": "Recovering plaintext from leaked hashed passwords (dehashing tools).",
    "sherlock": "Username search across hundreds of social networks.",
    "intelx": "Intelligence X — searches leaks, darknet and pastebin archives.",
    "osintframework": "Curated tree of OSINT resources grouped by data type.",
    "creepy": "Geolocation OSINT tool that maps targets from social media posts.",
    "tinfoleak": "Analyzes Twitter accounts for geolocation and metadata leaks.",
    "tweetfeed": "Live feed of IOCs (URLs, hashes) shared on Twitter/X.",
    "yandex": "Search engine with strong reverse-image and non-English index coverage.",
    "google earth": "Satellite imagery and 3D terrain for location-based research.",
    "google maps": "Mapping/street-level imagery for geolocation verification.",
    "bing maps": "Microsoft mapping with bird's-eye imagery for geoint.",
    "echosec": "Location-based social media monitoring platform.",
    "geocreepy": "Geo-location investigation across multiple social platforms.",
    "jitsi": "Open-source encrypted video calls (used for OPSEC comms).",
    "tor": "Anonymity network for routing traffic through onion relays.",
    "whois": "Protocol/database for domain registration ownership lookups.",
    "dnslytics": "DNS and IP relationship analytics for infrastructure mapping.",
    "viewdns": "Suite of DNS tools: reverse IP, history, whois, port scan.",
    "dnsdumpster": "Visual DNS mapper for discovering a domain's infrastructure.",
    "securitytrails": "Historical DNS/WHOIS and subdomain data platform.",
    "crt.sh": "Certificate Transparency log search revealing subdomains.",
    "virustotal": "Multi-engine file/URL scanning and threat-intel aggregation.",
    "mitmproxy": "Interactive HTTPS interception proxy for traffic analysis.",
    "wireshark": "Graphical packet-capture analyzer for network forensics.",
    "burp suite": "Web-app security testing proxy and scanner.",
    "metasploit": "Exploitation framework with a large module library.",
    "malware analysis": "Sandboxing and reversing malicious files (any analysis tooling).",
    "osint": "Open-Source Intelligence — collecting and analyzing public data.",
    "sigma": "Generic SIEM detection-rule format for threat detection.",
    "yara": "Pattern-matching language to classify malware families.",
    "stix": "Standardized format for structuring and sharing threat intel.",
    "cyberchef": "Swiss-army web tool for encoding/decoding and data wrangling.",
    "holehe": "Checks if an email is registered on 120+ sites via password-reset flows.",
    "ghidra": "Open-source reverse-engineering suite for binaries.",
    "obswitch": "alias",
}
del KNOWN_TOOLS["obswitch"]

VIDEO_CAP_DEFAULT = 15
TOOL_CONTEXT_RX = re.compile(r"[^.!?]{0,140}?\btool[s]?\b[^.!?]{0,140}", re.I)
CANDIDATE_RX = re.compile(r"\b([A-Z][A-Za-z0-9_\-]{2,20}(?:[ \-][A-Z][A-Za-z0-9]{2,10})?)\b")


def fetch_channel_videos(channel: str, cap: int):
    """Return list of dicts: id, title, url, date, description."""
    ydl_opts = {
        "extract_flat": "in_playlist",
        "quiet": True,
        "skip_download": True,
    }
    with yt_dlp.YoutubeDL(ydl_opts) as ydl:
        info = ydl.extract_info(channel, download=False)
        entries = info.get("entries") or []
        vids = []
        for e in entries:
            if e.get("_type") == "url" and e.get("ie_key") == "Youtube":
                vids.append({
                    "id": e["id"],
                    "title": e.get("title") or "",
                    "url": f"https://www.youtube.com/watch?v={e['id']}",
                })
            if len(vids) >= cap:
                break
    return vids, info.get("title", channel), info.get("uploader", ""), info.get("channel_url", "")


def fetch_video_details(video_id: str):
    """Fetch metadata + transcript via an Invidious mirror (bypasses YT bot-wall).
    Falls back to youtube_transcript_api if the mirror has no captions."""
    info = {}
    try:
        info = json.loads(_get(f"{INVIDIOUS}/api/v1/videos/{video_id}"))
    except Exception:
        pass
    title = info.get("title", "")
    description = info.get("description", "") or ""
    # strip HTML tags in description
    description = re.sub(r"<[^>]+>", " ", description)
    published = info.get("publishedText", "") or info.get("published", "")

    transcript = ""
    caps = info.get("captions", []) or []
    en = [c for c in caps if c.get("languageCode", "").startswith("en")]
    if not en and caps:
        en = caps[:1]
    if en:
        try:
            raw = _get(INVIDIOUS + en[0]["url"])
            transcript = vtt_to_plain(raw)
        except Exception:
            pass
    if not transcript:
        try:
            fetched = YouTubeTranscriptApi().fetch(video_id, languages=["en", "en-US", "en-GB"])
            transcript = " ".join(s.text for s in fetched)
        except Exception:
            pass
    return {
        "title": title,
        "upload_date": published,
        "description": description,
        "channel": info.get("author", ""),
        "transcript": transcript,
    }


CANDIDATE_STOP = set('''a an the this that these those and or but if then else for from with without into about after before end start once until while most more some another other any all each every what which who whom whose when where why how now new old let get got have has had having make made take took out off up down over under again further here there own same so too very can will just should own'''.split())

def extract_tools(video: dict, dictionary: dict):
    """Return {tool_name: {explanation, videos:set, evidence}}."""
    corpus = f"{video['title']} {video['description']} {video.get('transcript','')}".lower()
    found = {}
    # 1) dictionary hits
    for name, blurb in dictionary.items():
        if re.search(r"\b" + re.escape(name) + r"\b", corpus):
            found[name] = {"explanation": blurb, "videos": {video["url"]}}
    # 2) contextual candidates around the word "tool"
    for m in TOOL_CONTEXT_RX.finditer(video.get("transcript", "")):
        sentence = m.group(0).strip()
        if "tool" not in sentence.lower():
            continue
        # skip dictionary hits already in sentence handled above; grab new candidate
        for c in CANDIDATE_RX.findall(sentence):
            low = c.lower()
            if low in dictionary:
                continue  # already captured with a proper blurb
            if len(low) < 3 or low in ("the", "this", "that", "and", "you", "for", "tool", "tools"):
                continue
            key = low
            if any(w in CANDIDATE_STOP for w in key.split()):
                continue
            if len(key) < 4:
                continue
            found.setdefault(key, {"explanation": f'Mentioned as a tool: “…{sentence[:160]}…”',
                                   "videos": set()})
            found[key]["videos"].add(video["url"])
    return found


def make_pdf(outpath: str, channel_name: str, channel_url: str, videos: list, tools: dict):
    class PDF(FPDF):
        def header(self):
            self.set_font("Helvetica", "B", 12)
            self.cell(0, 8, latin(f"YouTube OSINT Report - {channel_name}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            self.set_font("Helvetica", "I", 8)
            self.cell(0, 5, latin(channel_url), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            self.ln(2)

    pdf = PDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Summary
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 8, "1. Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", size=10)
    pdf.multi_cell(0, 6, latin(
        f"Channel: {channel_name}\nVideos analyzed: {len(videos)}\n"
        f"Distinct tools/concepts found: {len(tools)}\nGenerated: {__import__('datetime').datetime.utcnow():%Y-%m-%d %H:%M} UTC"),
        new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # Tool list
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 8, "2. Tools & Concepts Mentioned (deduplicated)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", size=10)
    for name in sorted(tools):
        t = tools[name]
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(0, 6, latin(f"- {name.upper()}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, latin(f"   {t['explanation']}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        if t.get('link'):
            pdf.set_font("Helvetica", "I", 8)
            pdf.set_text_color(0, 0, 255)
            pdf.multi_cell(0, 5, latin(f"   Link: {t['link']}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_text_color(0, 0, 0)
        pdf.set_font("Helvetica", "I", 8)
        pdf.multi_cell(0, 5, latin(f"   seen in {len(t['videos'])} video(s)"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)

    # Per-video breakdown
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 8, "3. Per-Video Breakdown", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    for v in videos:
        pdf.set_font("Helvetica", "B", 11)
        pdf.multi_cell(0, 6, latin(f"{v['title']}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "I", 8)
        pdf.multi_cell(0, 5, latin(f"{v['url']}  ({v.get('date','?')})"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, latin(f"Content: {v.get('summary','(no transcript available - likely no captions)')[:600]}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        vtools = v.get("tools") or []
        pdf.multi_cell(0, 5, latin("Tools: " + (", ".join(vtools) if vtools else "none detected")), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(3)

    pdf.output(outpath)
    return outpath


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    channel = sys.argv[1]
    cap = int(sys.argv[2]) if len(sys.argv) > 2 else VIDEO_CAP_DEFAULT
    outpath = sys.argv[3] if len(sys.argv) > 3 else "youtube_report.pdf"

    vids, ch_name, ch_uploader, ch_url = fetch_channel_videos(channel, cap)
    if not vids:
        print(f"No videos found for {channel}")
        sys.exit(2)
    print(f"[*] {ch_name}: {len(vids)} videos found")

    master = defaultdict(lambda: {"explanation": "", "videos": set()})
    for i, v in enumerate(vids, 1):
        print(f"[*] ({i}/{len(vids)}) processing: {v['title'][:70]}")
        try:
            det = fetch_video_details(v["id"])
        except Exception as e:
            print(f"    ! failed: {e}")
            continue
        v["date"] = (det.get("upload_date") or "")[:8]
        v["summary"] = (det.get("description") or "")[:300]
        if det.get("transcript"):
            v["summary"] = det["transcript"][:400]
        found = extract_tools({**v, "description": det["description"], "transcript": det["transcript"]}, KNOWN_TOOLS)
        v["tools"] = sorted(found)
        for name, t in found.items():
            m = master[name]
            m["videos"].update(t["videos"])
            if not m["explanation"]:
                m["explanation"] = t["explanation"]

    tools = {k: {"explanation": v["explanation"], "videos": v["videos"]} for k, v in master.items()}
    Path(outpath).parent.mkdir(parents=True, exist_ok=True)
    out = make_pdf(outpath, ch_uploader or ch_name, ch_url, vids, tools)
    # also dump json
    json.dump({"videos": vids, "tools": {k: {"explanation": v["explanation"],
           "videos": list(v["videos"])} for k, v in tools.items()}},
          open(outpath.replace(".pdf", ".json"), "w"), indent=2)
    print(f"[+] PDF saved: {out}")
    print(f"[+] JSON saved: {outpath.replace('.pdf', '.json')}")


if __name__ == "__main__":
    main()
