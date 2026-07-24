import argparse
import json
import os
import sys

# Ensure the project root is in sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.orchestration.pipeline import SecurityPipeline

try:
    from colorama import Fore, Style
    from colorama import init as colorama_init

    colorama_init(autoreset=True)
    C_CYAN = Fore.CYAN
    C_GREEN = Fore.GREEN
    C_RED = Fore.RED
    C_YELLOW = Fore.YELLOW
    C_RESET = Style.RESET_ALL
    C_BRIGHT = Style.BRIGHT
except Exception:
    C_CYAN = C_GREEN = C_RED = C_YELLOW = C_RESET = C_BRIGHT = ""


def _print_log(msg: str, level: str):
    if level == "ERROR":
        print(f"{C_RED}[ERROR] {msg}{C_RESET}")
    elif level == "WARNING":
        print(f"{C_YELLOW}[WARNING] {msg}{C_RESET}")
    elif level == "STAGE":
        print(f"\n{C_CYAN}--- {msg} ---{C_RESET}")
    else:
        print(f"[INFO] {msg}")


def _print_stage(stage: str, status: str, detail: str):
    if status == "running":
        print(f"[*] {stage}...")
    elif status == "done":
        print(f"{C_GREEN}[+] {stage} completed.{C_RESET} {detail}")
    elif status == "error":
        print(f"{C_RED}[!] {stage} failed:{C_RESET} {detail}")


def _cmd_scan(args):
    """Execute a security scan on a target folder."""
    if not os.path.isdir(args.folder):
        print(f"{C_RED}Folder not found: {args.folder}{C_RESET}")
        sys.exit(1)

    pipeline = SecurityPipeline()

    if not args.json:
        print(f"{C_BRIGHT}{C_CYAN}Starting Scan on {args.folder}...{C_RESET}")

    result = pipeline.run_scan(
        project_folder=args.folder,
        project_id=1,  # Default CLI project ID
        force_reparse=args.no_cache,
        stage_callback=lambda s, st, d: (
            _print_stage(s, st, d) if not args.json else None
        ),
        log_callback=lambda m, l: _print_log(m, l) if not args.json else None,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"\n{C_BRIGHT}=== SCAN RESULTS ==={C_RESET}")
        print(f"Message: {result['message']}")
        print(f"Total Findings: {len(result['vulnerabilities'])}")

        for i, vuln in enumerate(result["vulnerabilities"], 1):
            sev = vuln.get("severity", "Info")
            color = (
                C_RED
                if sev == "Critical"
                else (
                    C_YELLOW
                    if sev == "High"
                    else C_CYAN if sev == "Medium" else C_GREEN
                )
            )
            print(
                f"\n{color}Finding {i}: [{sev}] CWE-{vuln.get('cwe')} in {vuln.get('function_name')}{C_RESET}"
            )
            print(f"  File: {vuln.get('file_path')}:{vuln.get('start_line')}")
            print(f"  Sink: {vuln.get('sink')}")
            print(f"  Confidence: {vuln.get('confidence')}%")
            if "explanation_json" in vuln and isinstance(
                vuln["explanation_json"], dict
            ):
                print(
                    f"  Explanation: {vuln['explanation_json'].get('why', '')[:150]}..."
                )


def _cmd_ingest_datasets(args):
    """Ingest security datasets into the Qdrant vector store."""
    from core.security_datasets.pipeline import SecurityDatasetPipeline

    print(f"{C_BRIGHT}{C_CYAN}=== Security Dataset Ingestion ==={C_RESET}")
    pipeline = SecurityDatasetPipeline(
        reset=args.reset,
        batch_size=args.batch_size,
        resume=args.resume,
        limit=args.limit,
    )
    result = pipeline.run()

    if args.json:
        print(json.dumps(result, indent=2))


def cli_main():
    parser = argparse.ArgumentParser(description="Code Forensics CLI")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    scan_parser.add_argument("folder", help="Target folder to scan")
    scan_parser.add_argument(
        "--no-cache", action="store_true", help="Force a fresh parse"
    )
    scan_parser.add_argument(
        "--json", action="store_true", help="Output results as JSON"
    )

    # ingest-datasets command
    ingest_parser = subparsers.add_parser(
        "ingest-datasets", help="Ingest security datasets into Qdrant"
    )
    ingest_parser.add_argument(
        "--reset",
        action="store_true",
        help="Reset the Qdrant collection before ingesting",
    )
    ingest_parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume ingestion from the last saved state",
    )
    ingest_parser.add_argument(
        "--batch-size",
        type=int,
        default=512,
        help="Number of records to process per batch (default 512)",
    )
    ingest_parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit total records ingested per dataset (for testing)",
    )
    ingest_parser.add_argument(
        "--json", action="store_true", help="Output manifest as JSON"
    )

    args = parser.parse_args()

    if args.command == "scan":
        _cmd_scan(args)
    elif args.command == "ingest-datasets":
        _cmd_ingest_datasets(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    cli_main()
