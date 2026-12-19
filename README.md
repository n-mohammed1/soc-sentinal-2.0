# SOC Sentinel

A lightweight, defensive security-operations toolkit for parsing indicators of compromise (IOCs) and triaging exported security events.

> Early-stage project. It is not a SIEM, EDR, malware scanner, or substitute for incident-response procedures.

## Features
- Extract IPv4 addresses, domains, URLs, and SHA-256 hashes from text.
- Defang common indicators (`hxxp`, `[.]`) before analysis.
- Validate and normalize extracted indicators.
- Produce JSON output suitable for downstream SOC workflows.
- No network lookups and no data is transmitted.

## Requirements
- Python 3.10+
- No runtime third-party dependencies

## Quick start
```bash
python -m soc_sentinel scan sample.txt
python -m soc_sentinel scan sample.txt --format json --output results.json
```

## Development
```bash
python -m pip install -e ".[dev]"
pytest
```

## Safety
Use only on data you are authorized to analyze. The tool performs local text parsing only. It does not connect to indicators, scan hosts, exploit systems, or execute files.

## Roadmap
- CSV and common firewall/proxy log input
- Configurable allowlists and suppressions
- STIX 2.1 export
- Additional tests and community-reviewed parsers

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). Please open an issue before large changes.

## License
MIT. See [LICENSE](LICENSE).
