from __future__ import annotations

import argparse
import json
from pathlib import Path

from .core import extract_iocs


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract common IOCs from a local text file.")
    parser.add_argument("scan", choices=["scan"], help="Run local IOC extraction.")
    parser.add_argument("file", type=Path, help="Input text file.")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--output", type=Path, help="Optional output file.")
    args = parser.parse_args()

    content = args.file.read_text(encoding="utf-8", errors="replace")
    result = extract_iocs(content)
    rendered = json.dumps(result, indent=2) if args.format == "json" else "\n".join(
        f"{kind}: {', '.join(values) if values else '(none)'}"
        for kind, values in result.items()
    )
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
