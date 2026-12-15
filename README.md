# misp-interactive-event

A guided, interactive CLI tool for creating DDoS and Artex events in [MISP](https://www.misp-project.org/), following the Streamlined MISP DDoS Playbook.

It walks you through prompts for all event details - with validation at every step - then creates a properly structured event in your MISP instance.

## What it creates

Each event is created with:

- **TLP tag** of your choice (`clear`, `green`, `amber`, `red`)
- **Event-type galaxy tag(s)**, depending on the event type (see [Event types](#event-types))
- **Workflow state** `draft`
- An **`ip-port` object** containing attacker (source) IPs, and optional destination IPs/ports
- An **`annotation` object** with your description
- Optional **TLS fingerprints** (JA3/JA3S/JA4 family as MISP objects; JARM/HASSH as attributes)

## Event types

Every event is either **DDoS** (default) or **Artex**. The type decides which galaxy tags the event gets; everything else (TLP, `workflow:state="draft"`, `ip-port` object, annotation, TLS fingerprints) is identical.

| | DDoS (default) | Artex |
|---|---|---|
| Fixed tag | `misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"` | `misp-galaxy:tool="ARTEX"` |
| Techniques | Not asked | Optional, 0 to 3 |

Artex techniques (you pick them by number; Enter skips):

| # | Technique | Tag added |
|---|---|---|
| 1 | scanning (T1595) | `misp-galaxy:mitre-attack-pattern="Active Scanning - T1595"` |
| 2 | exploitation (T1190) | `misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"` |
| 3 | brute-force (T1110) | `misp-galaxy:mitre-attack-pattern="Brute Force - T1110"` |

Techniques are optional: if you only have an IP list and do not know what each IP did, skip them.

After the event is created the tool checks that MISP attached every expected tag **as a galaxy cluster** (a plain tag with the same name does not count); if the reply does not list the clusters, it reads the event back once. If a tag is missing (for example the server's galaxies are out of date, or the API user cannot tag), the tool shows **Event created but tags incomplete** with the event URL and the missing tags. The event already exists as a draft: fix its tags in MISP instead of creating it again.

## Why it's minimal

- **No update check, no subprocess calls** - the tool never shells out or contacts anything other than your configured MISP URL.
- Single, focused command (no bundled sub-commands).
- Inline configuration loading - easy to read and audit.

## Requirements

- Python 3.8+
- Dependencies in [requirements.txt](requirements.txt) (`pymisp`, `click`, `rich`, `python-dotenv`)

## Installation

```bash
git clone https://github.com/mispquickshareorg/misp-interactive-event.git
cd misp-interactive-event
pip install -r requirements.txt
```

## Configuration

Copy the example environment file and fill in your MISP details:

```bash
cp .env.example .env
```

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `MISP_URL` | Yes | - | Base URL of your MISP instance (`https://...`) |
| `MISP_API_KEY` | Yes | - | Your MISP API authentication key |
| `MISP_VERIFY_SSL` | No | `true` | Set to `false` for self-signed certificates |
| `MISP_TIMEOUT` | No | `30` | Request timeout in seconds |

> **Note:** `.env` is git-ignored. Never commit real credentials.

## Usage

```bash
# Launch the interactive event creator
python main.py

# Use a specific env file
python main.py --env-file /path/to/.env

# Enable debug logging
python main.py --debug
```

You'll first be asked for the event type (`1) DDoS  2) Artex`, default 1). Then you're prompted for the event name, date, annotation, attacker IPs, optional destination IPs, TLP level, and optional TLS fingerprints. For Artex events a techniques prompt follows the TLP choice: enter numbers separated by commas (for example `1,3`) or press Enter to skip. A summary is shown for confirmation before anything is sent to MISP.

## Security notes

- The API key is read from the environment only and is never logged.
- The only network destination is the `MISP_URL` you configure.
- All inputs (IPs, dates, ports, fingerprints) are validated before submission.

## License

MIT
