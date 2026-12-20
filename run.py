import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core import run_unpack
from core.pe_utils import inspect_pe


def prompt_paths() -> tuple[Path, Path]:
    while True:
        raw_in = input("input: ").strip().strip('"').strip("'")
        if not raw_in:
            continue
        p = Path(raw_in).expanduser()
        if p.is_file():
            in_path = p.resolve()
            break
        print(f"not found: {p}")

    default_out = in_path.with_name(f"{in_path.stem}_unpacked{in_path.suffix or '.exe'}")
    raw_out = input(f"output [{default_out}]: ").strip().strip('"').strip("'")
    out_path = Path(raw_out).expanduser().resolve() if raw_out else default_out.resolve()
    return in_path, out_path


def main():
    ap = argparse.ArgumentParser(description="VMPeel - PE32 and PE32+ VMProtect unpacker")
    ap.add_argument("input_pe", nargs="?", help="packed PE32 or PE32+ path")
    ap.add_argument("--inspect", action="store_true", help="print PE32 or PE32+ metadata as JSON without running the target")
    ap.add_argument("output_pe", nargs="?", help="optional unpacked output path")
    ap.add_argument("-o", "--output", dest="output_flag", default=None, help="unpacked output path")
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--keep-workdir", action="store_true")
    ap.add_argument("--engine", choices=("auto", "static", "native", "emu"), default="auto",
                    help="auto: static Pack extraction on x86, native with Unicorn fallback on x64")
    ap.add_argument("--timeout", type=float, default=12.0, help="native OEP trap timeout in seconds")
    ap.add_argument("--max-chunks", type=int, default=1000)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--no-iat-patch", action="store_true", help="keep original VMP import stubs in .text (useful for running CRC-protected virtualized binaries)")
    ap.add_argument("--iat-layout", choices=("stable", "original"), default="stable",
                    help="startup imports: use fresh slots (default) or infer original slots for static analysis")
    ap.add_argument("--keep-packer", action="store_true", help="retain the packer entrypoint section in rebuilt PE")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    if args.inspect:
        if not args.input_pe or args.output_pe or args.output_flag:
            ap.error("--inspect requires one input path and no output path")
        print(json.dumps(inspect_pe(Path(args.input_pe).expanduser()), indent=2))
        return

    out_arg = args.output_flag or args.output_pe
    if args.input_pe:
        in_pe = Path(args.input_pe).expanduser()
        out_exe = Path(out_arg).expanduser() if out_arg else in_pe.with_name(f"{in_pe.stem}_unpacked{in_pe.suffix or '.exe'}")
    else:
        in_pe, out_exe = prompt_paths()

    try:
        res = run_unpack(
            in_pe=in_pe,
            out_exe=out_exe,
            workdir=Path(args.workdir) if args.workdir else None,
            keep_workdir=args.keep_workdir or bool(args.workdir),
            max_chunks=args.max_chunks,
            force=args.force,
            patch_iat=not args.no_iat_patch,
            keep_packer=args.keep_packer,
            engine=args.engine,
            native_timeout=args.timeout,
            quiet=args.quiet,
            iat_layout=args.iat_layout,
        )
    except ValueError as exc:
        ap.error(str(exc))
    if args.quiet:
        report = {"status": res["status"]}
        if res.get("rebuild", {}).get("arch") == "x86":
            report["pack_removed"] = res["rebuild"]["pack_removed"]
        print(json.dumps(report))


if __name__ == "__main__":
    main()
