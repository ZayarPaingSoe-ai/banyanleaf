"""BanyanLeaf v0.1.0 command-line interface (pure stdlib argparse)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from banyanleaf import __version__
from banyanleaf.compiler import build_pack
from banyanleaf.constants import BanyanLeafError, VerifyStatus
from banyanleaf.crypto import (
    generate_keypair,
    sign_archive,
    sign_trust_list,
    verify_archive,
)
from banyanleaf.pdf_extract import extract_pdf_to_drafts
from banyanleaf.search import search_archive


def _configure_utf8_streams() -> None:
    """Ensure UTF-8 output on Windows consoles for Thai and Burmese scripts."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (OSError, ValueError):
                pass


def _emit_json(data: dict[str, Any]) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="banyanleaf",
        description="Offline-first signed Disaster Risk Reduction (DRR) pack toolchain.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"banyanleaf {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_keygen = sub.add_parser("keygen", help="Generate an Ed25519 key pair.")
    p_keygen.add_argument("--out", required=True, type=Path, help="Output directory.")
    p_keygen.add_argument(
        "--role", required=True, choices=["root", "issuer"], help="Key governance role."
    )
    p_keygen.add_argument("--name", required=True, help="Key filename label.")
    p_keygen.add_argument("--json", action="store_true", help="Emit JSON output.")

    # trust-sign
    p_ts = sub.add_parser(
        "trust-sign", help="Sign canonical trust-list.json with Root keys."
    )
    p_ts.add_argument(
        "--trust-list", required=True, type=Path, help="Input trust-list.json path."
    )
    p_ts.add_argument(
        "--keys",
        required=True,
        help="Comma-separated list of Root Ed25519 private key paths.",
    )
    p_ts.add_argument(
        "--out", required=True, type=Path, help="Output signed trust-list path."
    )
    p_ts.add_argument("--json", action="store_true", help="Emit JSON output.")

    # extract-pdf
    p_pdf = sub.add_parser(
        "extract-pdf", help="Extract PDF into safety-gated draft Markdown files."
    )
    p_pdf.add_argument("pdf", type=Path, help="Input PDF file path.")
    p_pdf.add_argument("--out", required=True, type=Path, help="Draft output directory.")
    p_pdf.add_argument("--json", action="store_true", help="Emit JSON output.")

    # build
    p_build = sub.add_parser(
        "build", help="Compile verified Markdown/CSV/Opus inputs into deterministic archive."
    )
    p_build.add_argument(
        "--input", required=True, type=Path, help="Verified source directory."
    )
    p_build.add_argument(
        "--kind", required=True, choices=["blpack", "bllang"], help="Archive kind."
    )
    p_build.add_argument(
        "--out", required=True, type=Path, help="Output .blpack/.bllang path."
    )
    p_build.add_argument("--json", action="store_true", help="Emit JSON output.")

    # sign
    p_sign = sub.add_parser(
        "sign", help="Detach-sign manifest.json inside a pack archive with Ed25519."
    )
    p_sign.add_argument(
        "--archive", required=True, type=Path, help="Target .blpack/.bllang archive."
    )
    p_sign.add_argument(
        "--key", required=True, type=Path, help="Issuer Ed25519 private key (.key)."
    )
    p_sign.add_argument("--issuer-id", required=True, help="Registered issuer ID.")
    p_sign.add_argument("--json", action="store_true", help="Emit JSON output.")

    # verify
    p_verify = sub.add_parser(
        "verify", help="Verify archive offline against signed trust list and Root keys."
    )
    p_verify.add_argument(
        "--archive", required=True, type=Path, help="Target .blpack/.bllang archive."
    )
    p_verify.add_argument(
        "--trust-list", required=True, type=Path, help="Signed trust-list JSON path."
    )
    p_verify.add_argument(
        "--root-keys",
        required=True,
        type=Path,
        help="Directory containing trusted Root *.pub keys.",
    )
    p_verify.add_argument(
        "--last-sequence",
        type=int,
        default=None,
        help="Highest previously observed trust-list sequence for anti-rollback.",
    )
    p_verify.add_argument(
        "--now",
        default=None,
        help="Evaluation timestamp (ISO 8601 UTC) overriding current clock.",
    )
    p_verify.add_argument("--json", action="store_true", help="Emit JSON output.")

    # search
    p_search = sub.add_parser(
        "search", help="Search archive using SQLite 3.28-compatible FTS5 and aliases."
    )
    p_search.add_argument(
        "--archive", required=True, type=Path, help="Target .blpack/.bllang archive."
    )
    p_search.add_argument("--query", required=True, help="Search query text.")
    p_search.add_argument(
        "--lang", choices=["en", "th", "my"], default=None, help="Optional language filter."
    )
    p_search.add_argument("--limit", type=int, default=20, help="Maximum hits to return.")
    p_search.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    _configure_utf8_streams()
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            result = generate_keypair(args.out, args.role, args.name)
            if args.json:
                _emit_json(result)
            else:
                print(
                    f"Generated {result['role']} keypair '{result['name']}' "
                    f"(key_id={result['key_id']})\n"
                    f"  private: {result['private_key_path']}\n"
                    f"  public:  {result['public_key_path']}"
                )
            return 0

        if args.command == "trust-sign":
            key_paths = [Path(k.strip()) for k in args.keys.split(",") if k.strip()]
            result = sign_trust_list(args.trust_list, key_paths, args.out)
            if args.json:
                _emit_json(result)
            else:
                print(
                    f"Signed trust list sequence={result['sequence']} "
                    f"with {result['signatures_count']} signature(s) -> {result['out_path']}"
                )
            return 0

        if args.command == "extract-pdf":
            result = extract_pdf_to_drafts(args.pdf, args.out)
            if args.json:
                _emit_json(result)
            else:
                print(
                    f"Extracted {result['sections_count']} draft section(s) -> {result['out_dir']}"
                )
                print("ALL extracted files have review_status: draft and require human review.")
                for w in result["warnings"]:
                    print(
                        f"  [WARNING] {w['code']} (page {w['page']}): {w['detail']}",
                        file=sys.stderr,
                    )
            return 0

        if args.command == "build":
            result = build_pack(args.input, args.kind, args.out)
            if args.json:
                _emit_json(result)
            else:
                print(
                    f"Built {result['pack_kind']} '{result['pack_id']}' v{result['version']} "
                    f"-> {result['out_path']} ({result['archive_bytes']} bytes, "
                    f"sha256={result['sha256_archive']})"
                )
            return 0

        if args.command == "sign":
            result = sign_archive(args.archive, args.key, args.issuer_id)
            if args.json:
                _emit_json(result)
            else:
                print(
                    f"Signed '{result['pack_id']}' as issuer '{result['issuer_id']}' "
                    f"-> {result['archive_path']} ({result['archive_bytes']} bytes)"
                )
            return 0

        if args.command == "verify":
            report = verify_archive(
                args.archive,
                args.trust_list,
                args.root_keys,
                last_sequence=args.last_sequence,
                now_iso=args.now,
            )
            if args.json:
                _emit_json(report)
            else:
                print(f"STATUS: {report['status']}")
                if report["error_code"]:
                    print(f"ERROR_CODE: {report['error_code']}")
                print(f"MESSAGE: {report['message']}")
                if report["expiry_banner"]:
                    print(f"BANNER: {report['expiry_banner']}")
                if report["pack_id"]:
                    print(
                        f"PACK: {report['pack_id']} v{report['version']} "
                        f"({report['pack_kind']}, issuer={report['issuer_id']}, "
                        f"root_signers={report['valid_root_signers']}, "
                        f"trust_seq={report['trust_sequence']})"
                    )
            return 0 if report["status"] in (
                VerifyStatus.VALID.value,
                VerifyStatus.VALID_EXPIRED.value,
            ) else 1

        if args.command == "search":
            payload = search_archive(
                args.archive,
                args.query,
                lang=args.lang,
                limit=args.limit,
            )
            if args.json:
                _emit_json(payload)
            else:
                print(
                    f"Search '{payload['query']}' in {payload['pack_id']} "
                    f"({payload['count']} hit(s), tokens={payload['query_tokens']})"
                )
                for hit in payload["results"]:
                    print(
                        f"  - [{hit['lang_code']}] {hit['section_id']}: "
                        f"{hit['title']} ({hit['match_source']})"
                    )
            return 0

    except (BanyanLeafError, FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
