# YouTube OSINT Reporter

Scrape every video from any YouTube channel, extract the **tools and concepts**
mentioned in the transcripts, and generate a clean **PDF intelligence report**
with one-line explanations and links to every tool.

## What it does

1. **Channel listing** — pulls the full video list from any channel URL/handle (via `yt-dlp`)
2. **Transcript harvesting** — fetches auto-generated/manual captions for each video
   (via an Invidious mirror, with a direct `youtube-transcript-api` fallback —
   YouTube rate-limits anonymous API access, the mirror route avoids the bot-wall)
3. **Tool extraction**
   - Dictionary match against a curated OSINT/security tool list (explanations + official links)
   - Contextual pattern mining: sentences around the word "tool" are mined for candidate names
   - Stop-word filtering to keep the list clean
4. **Link enrichment** — every known tool gets its official URL; unknowns are searched live (DuckDuckGo)
5. **PDF report** — summary, deduplicated master tool list (explanation + link + video count),
   per-video breakdown. A machine-readable JSON dump is written alongside.

## Example output

```
$ python yt_osint_reporter.py "https://www.youtube.com/@SomeOSINTChannel/videos" 81 report.pdf

[*] SomeOSINTChannel - Videos: 81 videos found
[*] (1/81) processing: TRACK Instagram Posts Location - FREE Tool
...
[+] PDF saved: report.pdf
[+] JSON saved: report.json
```

The PDF contains:
- **1. Summary** — channel, videos analyzed, tools found
- **2. Tools & Concepts Mentioned** — one-liner + link per tool
- **3. Per-Video Breakdown** — title, URL, transcript excerpt, tools detected per video

## Install

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

Requires Python 3.9+. `yt-dlp` needs no API key; no YouTube Data API is used.

## Usage

```bash
# last 20 videos
python yt_osint_reporter.py "https://www.youtube.com/@SomeChannel/videos" 20 out.pdf

# whole channel (use a big number)
python yt_osint_reporter.py "@SomeChannel" 500 out.pdf
```

Positional args: `channel_url_or_handle` `max_videos` `output.pdf`

## Configuration

- `INVIDIOUS` — Invidious mirror used for metadata/transcripts. Public mirrors
  die often; if you get empty transcripts, swap in a live one from
  https://api.invidious.io/instances.json
- `KNOWN_TOOLS` — extend this dictionary to improve detection quality for your niche

## Notes & limits

- YouTube aggressively bot-walls datacenter IPs. The Invidious route handles most
  cases; for heavy use, provide cookies to yt-dlp (`--cookies-from-browser`).
- Auto-generated captions quality = extraction quality. Non-English channels
  yield thinner results unless captions exist.
- Tool extraction is heuristic (dictionary + context patterns), not an AI summary.
  It favors precision over recall on unknown tools.

## Legal

For OSINT research on public content only. Respect YouTube's ToS and each
channel's content rights. Provided as-is, MIT licensed.
