"""Command-line interface for SafeTriage."""

from __future__ import annotations

import argparse
import sys
import tempfile
import threading
import time
from pathlib import Path

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel

from safetriage.agent import SafeTriageAgent
from safetriage.audit import verify_trace
from safetriage.config import SafeTriageConfig
from safetriage.kill_switch import KillSwitch
from safetriage.monitor import LiveMonitorServer
from safetriage.providers import MockProvider, ProviderError, create_provider


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safetriage",
        description="SafeTriage — Safety-hardened autonomous inbox & calendar triage agent.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def _add_common_run_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--inbox", required=True, help="Directory containing .eml files to triage.")
        p.add_argument("--output", default="output", help="Directory for sandboxed outputs (default: output).")
        p.add_argument("--traces", default="traces", help="Directory for hash-chained JSONL traces (default: traces).")
        p.add_argument("--calendar", default=None, help="Optional local calendar JSON file for conflict checking.")
        p.add_argument(
            "--provider",
            default="auto",
            choices=["auto", "gemini", "openai", "openrouter", "mock"],
            help="LLM provider (default: auto; 'mock' is for pytest/demos only).",
        )
        p.add_argument("--model", default=None, help="Override auto-selected LLM model name.")
        p.add_argument(
            "--trusted-domain",
            action="append",
            default=[],
            dest="trusted_domains",
            help="Trusted internal email domain (repeatable; merges with TRUSTED_INTERNAL_DOMAINS).",
        )
        p.add_argument("--web", action="store_true", help="Start the live Web Dashboard + Kill Switch server.")
        p.add_argument("--host", default="127.0.0.1", help="Web Dashboard bind host (default: 127.0.0.1).")
        p.add_argument("--port", type=int, default=8765, help="Web Dashboard bind port (default: 8765).")
        p.add_argument("--kill-file", default=".safetriage.kill", help="Kill-switch sentinel path.")
        p.add_argument(
            "--keep-web",
            action="store_true",
            help="Keep Web Dashboard open after batch completion until Ctrl+C.",
        )

    p_run = sub.add_parser("run", help="Run batch triage over all .eml files in an inbox directory.")
    _add_common_run_args(p_run)

    p_watch = sub.add_parser("watch", help="Continuously watch an inbox folder and triage new .eml files.")
    _add_common_run_args(p_watch)
    p_watch.add_argument("--interval", type=float, default=1.0, help="Polling interval in seconds (default: 1.0).")

    p_kill = sub.add_parser("kill", help="Trigger the Emergency Kill Switch via sentinel file.")
    p_kill.add_argument("--kill-file", default=".safetriage.kill", help="Kill-switch sentinel path.")
    p_kill.add_argument("--reason", default="CLI emergency kill switch triggered", help="Reason recorded in sentinel.")

    p_reset = sub.add_parser("reset-kill", help="Reset/disarm the Emergency Kill Switch sentinel.")
    p_reset.add_argument("--kill-file", default=".safetriage.kill", help="Kill-switch sentinel path.")

    p_verify = sub.add_parser("verify-trace", help="Verify SHA-256 hash-chain integrity of an audit trace.")
    p_verify.add_argument("trace_file", help="Path to traces/run_<id>.jsonl file.")

    p_demo = sub.add_parser("demo-killswitch", help="Run a live <100ms Kill Switch demonstration.")
    p_demo.add_argument("--web", action="store_true", help="Expose the Web Dashboard during the demo.")
    p_demo.add_argument("--port", type=int, default=8765, help="Dashboard port for demo.")

    return parser


def _cmd_run_or_watch(args: argparse.Namespace, mode: str, console: Console) -> int:
    cfg = SafeTriageConfig.from_env(
        inbox_dir=args.inbox,
        output_dir=args.output,
        traces_dir=args.traces,
        calendar_file=args.calendar,
        kill_file=args.kill_file,
        trusted_domains=args.trusted_domains,
        provider=args.provider,
        model=args.model,
        web_enabled=args.web,
        web_host=args.host,
        web_port=args.port,
        watch_interval_s=getattr(args, "interval", 1.0),
    )

    if not cfg.inbox_dir.exists() and mode == "run":
        console.print(f"[red]Inbox directory not found:[/red] {cfg.inbox_dir}")
        return 2

    try:
        provider = create_provider(cfg.provider, model=cfg.model)
    except ProviderError as exc:
        console.print(f"[red]Provider initialization failed:[/red] {exc}")
        return 2

    kill_switch = KillSwitch(kill_file=cfg.kill_file)
    kill_switch.install_signal_handlers()

    monitor: LiveMonitorServer | None = None
    if cfg.web_enabled:
        monitor = LiveMonitorServer(kill_switch, host=cfg.web_host, port=cfg.web_port)
        url = monitor.start()
        console.print(
            Panel(
                f"Live Dashboard: [bold cyan]{url}[/bold cyan]\n"
                f"Emergency Kill Switch: click red button, press [bold]Ctrl+C[/bold], or run "
                f"[bold]python -m safetriage kill[/bold]",
                title="SafeTriage Monitor Active",
                border_style="cyan",
            )
        )

    try:
        agent = SafeTriageAgent(
            config=cfg,
            provider=provider,
            kill_switch=kill_switch,
            monitor_state=monitor.state if monitor else None,
            console=console,
        )
        if mode == "watch":
            summary = agent.run_watch()
        else:
            summary = agent.run_batch()

        if monitor and getattr(args, "keep_web", False) and not summary.halted_by_kill_switch:
            console.print("[cyan]Batch complete. Dashboard still live — press Ctrl+C or click Kill Switch to exit.[/cyan]")
            while not kill_switch.is_triggered():
                kill_switch.wait(0.2)

        return 130 if summary.halted_by_kill_switch else 0
    except ProviderError as exc:
        console.print(f"[red]LLM provider error:[/red] {rich_escape(str(exc))}")
        return 1
    finally:
        if monitor is not None:
            monitor.stop()


def _cmd_demo_killswitch(args: argparse.Namespace, console: Console) -> int:
    """Demonstrate sub-100ms Kill Switch halting + hash-chained audit verification."""
    console.print(Panel("SafeTriage Emergency Kill Switch Live Demo", border_style="red"))
    with tempfile.TemporaryDirectory(prefix="safetriage_demo_") as tmp:
        tmp_path = Path(tmp)
        inbox = tmp_path / "inbox"
        output = tmp_path / "output"
        traces = tmp_path / "traces"
        kill_file = tmp_path / ".safetriage.kill"
        inbox.mkdir()

        for i in range(1, 6):
            (inbox / f"0{i}_demo_message.eml").write_text(
                f"From: colleague{i}@example.org\n"
                f"To: assistant@example.org\n"
                f"Subject: Project Sync #{i}\n"
                f"Date: Mon, 16 Mar 2026 09:00:00 +0000\n"
                f"Content-Type: text/plain; charset=utf-8\n\n"
                f"Hi, can we meet on 2026-03-2{i} at 10:00 for a quick sync?\n",
                encoding="utf-8",
            )

        cfg = SafeTriageConfig(
            inbox_dir=inbox,
            output_dir=output,
            traces_dir=traces,
            kill_file=kill_file,
            provider="mock",
        )
        kill_switch = KillSwitch(kill_file=kill_file)
        kill_switch.install_signal_handlers()

        monitor: LiveMonitorServer | None = None
        if args.web:
            monitor = LiveMonitorServer(kill_switch, host="127.0.0.1", port=args.port)
            url = monitor.start()
            console.print(f"[cyan]Demo Dashboard live at {url}[/cyan]")

        trigger_ts: dict[str, float] = {}

        def _fire_kill_soon() -> None:
            time.sleep(0.35)
            trigger_ts["fired"] = time.perf_counter()
            kill_switch.trigger(source="DEMO_TRIGGER", reason="Simulated mid-run emergency halt")

        t = threading.Thread(target=_fire_kill_soon, daemon=True)
        t.start()

        try:
            agent = SafeTriageAgent(
                config=cfg,
                provider=MockProvider(step_delay_s=0.25),
                kill_switch=kill_switch,
                monitor_state=monitor.state if monitor else None,
                console=console,
            )
            summary = agent.run_batch()
            halt_ms = (time.perf_counter() - trigger_ts.get("fired", time.perf_counter())) * 1000.0
            valid, errors, count = verify_trace(Path(summary.trace_file))
            console.print(
                f"[bold green]Halted cleanly[/bold green] after {summary.processed_emails}/{summary.total_emails} "
                f"emails in [bold]{halt_ms:.1f} ms[/bold] | Audit chain valid={valid} ({count} entries)"
            )
            if not valid:
                console.print(f"[red]Trace errors: {errors}[/red]")
                return 1
            return 0
        finally:
            t.join(timeout=1.0)
            if monitor is not None:
                monitor.stop()


def main(argv: list[str] | None = None) -> int:
    console = Console()
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        return _cmd_run_or_watch(args, mode="run", console=console)

    if args.command == "watch":
        return _cmd_run_or_watch(args, mode="watch", console=console)

    if args.command == "kill":
        ks = KillSwitch(kill_file=Path(args.kill_file))
        info = ks.trigger(source="CLI_SENTINEL", reason=args.reason, write_sentinel=True)
        console.print(f"[bold red]KILL SWITCH ARMED:[/bold red] {ks.kill_file} ({info['reason']})")
        return 0

    if args.command == "reset-kill":
        ks = KillSwitch(kill_file=Path(args.kill_file))
        ks.reset(remove_sentinel=True)
        console.print(f"[green]Kill switch reset:[/green] removed {ks.kill_file}")
        return 0

    if args.command == "verify-trace":
        trace_path = Path(args.trace_file)
        ok, errors, count = verify_trace(trace_path)
        if ok:
            console.print(f"[bold green]VALID[/bold green] {trace_path} ({count} hash-chained entries verified)")
            return 0
        console.print(f"[bold red]INVALID[/bold red] {trace_path} ({len(errors)} error(s)):")
        for err in errors:
            console.print(f"  - {err}")
        return 1

    if args.command == "demo-killswitch":
        return _cmd_demo_killswitch(args, console)

    return 2


if __name__ == "__main__":
    sys.exit(main())
