from __future__ import annotations

import argparse
import glob
import hashlib
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate SHA-256 checksums for release artifacts.",
    )
    parser.add_argument(
        "pattern",
        help="Glob pattern selecting files to hash.",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Checksum output file.",
    )

    args = parser.parse_args()

    files = sorted(
        Path(path) for path in glob.glob(args.pattern) if Path(path).is_file()
    )

    if not files:
        raise SystemExit(f"No files matched checksum pattern: {args.pattern}")

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    lines = [f"{sha256(path)}  {path.name}" for path in files]

    output.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Wrote {len(files)} checksum(s) to {output}")


if __name__ == "__main__":
    main()
