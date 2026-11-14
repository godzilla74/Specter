"""Specter CLI: the conversation IS the workflow.

Type plain text to talk to the agent. Slash commands manage scope, sessions,
approval, and the proxy.
"""
from __future__ import annotations

import sys

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm

from . import audit, ca, config, db
from .agent import Agent
from .tools import ToolContext

console = Console()


def _approve(summary: str, detail: str) -> bool:
    console.print(Panel(f"[bold yellow]{summary}[/]\n[dim]{detail}[/]",
                        title="[red]ACTIVE ACTION — approve?[/]", border_style="red"))
    try:
        return Confirm.ask("  Send this?", default=False)
    except (EOFError, KeyboardInterrupt):
        return False


def _on_tool(name: str, args: dict) -> None:
    preview = {k: (v if not isinstance(v, list) else f"[{len(v)} items]")
               for k, v in args.items()}
    console.print(f"[cyan]→ {name}[/] [dim]{preview}[/]")


HELP = """[bold]Specter commands[/]
  [cyan]/scope add <host>[/]   add a host to the active-test allowlist
  [cyan]/scope rm <host>[/]    remove a host
  [cyan]/scope list[/]         show scope
  [cyan]/exclude add|rm|list[/]  hosts dropped at capture (telemetry/background noise)
  [cyan]/clear [findings][/]   wipe captured traffic (add 'findings' to wipe those too)
  [cyan]/session <name>[/]     set the capture auth-label (admin/user/anon); 'none' to clear
  [cyan]/approval on|off[/]    toggle approval gate for active actions (default on)
  [cyan]/proxy[/]              print the command to start the capturing proxy
  [cyan]/ca[/]                 show the Specter CA and how to trust it
  [cyan]/findings[/]           list recorded findings
  [cyan]/audit[/]              show recent audited actions
  [cyan]/model <name>[/]       switch Ollama model
  [cyan]/help  /quit[/]
Anything else is sent to the agent."""


def _cmd(line: str, ctx: ToolContext, agent: Agent) -> bool:
    parts = line.strip().split()
    cmd = parts[0].lower()
    arg = " ".join(parts[1:]).strip()
    s = ctx.settings
    if cmd in ("/quit", "/exit"):
        return False
    if cmd == "/help":
        console.print(HELP)
    elif cmd == "/scope":
        sub = parts[1].lower() if len(parts) > 1 else "list"
        val = " ".join(parts[2:]).strip()
        if sub == "add" and val:
            if val not in s.scope_hosts:
                s.scope_hosts.append(val); s.save()
            console.print(f"[green]scope +[/] {val}")
            audit.log("scope_add", host=val)
        elif sub in ("rm", "remove") and val:
            s.scope_hosts = [h for h in s.scope_hosts if h != val]; s.save()
            console.print(f"[green]scope -[/] {val}")
            audit.log("scope_rm", host=val)
        else:
            console.print(f"scope: [bold]{s.scope_hosts or '(empty — active actions refused)'}[/]")
    elif cmd == "/session":
        name = arg or "none"
        f = config.DATA_DIR / "active_session"
        f.write_text("" if name == "none" else name)
        console.print(f"[green]capture session label:[/] {name}")
    elif cmd == "/approval":
        if arg in ("on", "off"):
            s.require_approval = (arg == "on"); s.save()
        console.print(f"approval gate: [bold]{'ON' if s.require_approval else 'OFF'}[/]")
    elif cmd == "/proxy":
        console.print(Panel(
            f"mitmdump -s specter/capture.py --set confdir='{ca.CA_DIR}' "
            f"--listen-host {config.PROXY_HOST} -p {config.PROXY_PORT}\n\n"
            f"[dim]Point your browser's proxy at {config.PROXY_HOST}:{config.PROXY_PORT}.\n"
            f"HTTPS is signed by the Specter CA (see /ca to install it).[/]",
            title="start capture", border_style="green"))
    elif cmd == "/ca":
        info = ca.ensure()
        console.print(Panel(ca.install_instructions(),
                            title=f"Specter CA  [{'created' if info['created'] else 'exists'}]",
                            border_style="green"))
    elif cmd == "/findings":
        from .tools import list_findings
        for f in list_findings(ctx)["findings"]:
            console.print(f"  [bold]#{f['id']}[/] [{f['severity']}] {f['title']} "
                          f"[dim]flow={f['flow_id']} {f['status']}[/]")
    elif cmd == "/audit":
        for e in audit.tail(20):
            console.print(f"  [dim]{e.get('iso','')}[/] {e.get('event')} "
                          f"{ {k:v for k,v in e.items() if k not in ('ts','iso','event')} }")
    elif cmd == "/model":
        if arg:
            s.model = arg; s.save(); agent.model = arg
        console.print(f"model: [bold]{s.model}[/]")
    elif cmd == "/exclude":
        sub = parts[1].lower() if len(parts) > 1 else "list"
        val = " ".join(parts[2:]).strip()
        if sub == "add" and val:
            if val not in s.exclude_hosts:
                s.exclude_hosts.append(val); s.save()
            console.print(f"[green]exclude +[/] {val}")
        elif sub in ("rm", "remove") and val:
            s.exclude_hosts = [h for h in s.exclude_hosts if h != val]; s.save()
            console.print(f"[green]exclude -[/] {val}")
        else:
            console.print(f"excluded: [bold]{s.exclude_hosts}[/]")
    elif cmd == "/clear":
        wipe_f = "findings" in arg.lower()
        conn = db.connect()
        with conn:
            if wipe_f:
                nfind = conn.execute("DELETE FROM findings").rowcount
                nf = conn.execute("DELETE FROM flows").rowcount
            else:
                nfind = 0
                nf = conn.execute("DELETE FROM flows WHERE id NOT IN "
                                  "(SELECT flow_id FROM findings WHERE flow_id IS NOT NULL)").rowcount
        conn.close()
        audit.log("clear", flows=nf, findings=nfind)
        console.print(f"[green]cleared[/] {nf} flows" + (f", {nfind} findings" if wipe_f else " (kept evidence flows)"))
    else:
        console.print(f"[red]unknown command[/] {cmd}  (try /help)")
    return True


def main() -> None:
    db.init()
    settings = config.Settings.load()
    ca_info = ca.ensure()
    ctx = ToolContext(settings=settings, approve=_approve)
    agent = Agent(ctx)
    console.print(Panel("[bold]Specter[/] — conversational web app pentesting\n"
                        f"[dim]model={settings.model}  scope={settings.scope_hosts or '(empty)'}  "
                        f"approval={'ON' if settings.require_approval else 'OFF'}[/]\n"
                        "Set scope first: [cyan]/scope add juice-shop.local[/]   then just talk. /help",
                        border_style="magenta"))
    if ca_info["created"]:
        console.print(f"[green]Generated Specter CA[/] at [dim]{ca_info['ca_dir']}[/] "
                      f"— run [cyan]/ca[/] to trust it for HTTPS capture.")
    while True:
        try:
            line = console.input("[bold magenta]specter>[/] ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\nbye"); break
        if not line:
            continue
        if line.startswith("/"):
            if not _cmd(line, ctx, agent):
                console.print("bye"); break
            continue
        try:
            out = agent.chat(line, on_tool=_on_tool)
            console.print(Panel(out or "(no text)", border_style="blue"))
        except Exception as e:
            console.print(f"[red]error:[/] {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
