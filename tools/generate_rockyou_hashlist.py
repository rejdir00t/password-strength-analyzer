import argparse
import hashlib
from pathlib import Path


def sha1_upper(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8", errors="ignore")).hexdigest().upper()


def main():
    parser = argparse.ArgumentParser(
        description="Generate split SHA-1 hash blocklist parts from a local RockYou wordlist."
    )
    parser.add_argument("--input", default="data/rockyou.txt", help="Path to local rockyou.txt file.")
    parser.add_argument("--limit", type=int, default=1_000_000, help="Number of lines to process.")
    parser.add_argument("--parts", type=int, default=4, help="Number of output files.")
    parser.add_argument("--output-dir", default="data", help="Output directory.")
    args = parser.parse_args()

    input_path = Path(args.input)
    output_dir = Path(args.output_dir)

    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    output_dir.mkdir(parents=True, exist_ok=True)

    hashes = []
    seen = set()

    print(f"Reading first {args.limit:,} entries from {input_path}...")

    with input_path.open("r", encoding="latin-1", errors="ignore") as f:
        for index, line in enumerate(f, start=1):
            if index > args.limit:
                break

            password = line.rstrip("\n\r")
            if not password:
                continue

            digest = sha1_upper(password)
            if digest not in seen:
                seen.add(digest)
                hashes.append(digest)

    print(f"Generated {len(hashes):,} unique SHA-1 hashes.")

    chunk_size = (len(hashes) + args.parts - 1) // args.parts

    for part_index in range(args.parts):
        chunk = hashes[part_index * chunk_size : (part_index + 1) * chunk_size]
        if not chunk:
            continue

        output_file = output_dir / f"rockyou_top_1m_sha1_part_{part_index + 1:02d}.txt"
        output_file.write_text("\n".join(chunk) + "\n", encoding="utf-8")
        print(f"Wrote {len(chunk):,} hashes to {output_file}")

    print("Done.")


if __name__ == "__main__":
    main()
