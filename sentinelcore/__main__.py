"""Command line: python -m sentinelcore <command>."""
import argparse
import json
import sys

from . import NAME, __version__


def _hw(args):
    from . import hw
    p = hw.profile()
    if args.json:
        print(json.dumps(p, indent=2))
        return 0
    c = p["cpu"]
    print(f"{NAME} hardware profile  ·  preset {p['preset']}")
    print(f"  CPU   {c['name']}  ({c['logical']} threads" +
          (f", {len(c['p_cores'])} P + {len(c['e_cores'])} E)" if c["hybrid"] else ")"))
    print(f"  RAM   {p['ram_gb']} GB")
    for g in p["gpus"]:
        print(f"  GPU   {g['name']}" + (f"  {g['vram_gb']} GB VRAM" if g.get("vram_gb") else ""))
    print(f"  NPU   {p['npu']['name'] or 'none found'}")
    print(f"  Power {'AC' if hw.on_ac() else 'battery' if hw.on_ac() is False else 'unknown'}"
          f"{'  ·  fullscreen app running' if hw.fullscreen() else ''}")
    print("  Placement")
    for k, v in p["placement"].items():
        print(f"    {k:<8} {v}")
    ok, why = hw.gpu_policy(p)
    print(f"  GPU judge right now: {'yes' if ok else 'no'} ({why})")
    if p["judge_model"]:
        print(f"  Judge model: ollama pull {p['judge_model']['tag']}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sentinelcore", description=f"{NAME} {__version__}: resident AI-security sensor")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("serve", help="run the daemon and dashboard")
    s.add_argument("--port", type=int)
    s.add_argument("--no-browser", action="store_true")
    sub.add_parser("hook", help="(called by Claude Code) handle one hook event on stdin")
    i = sub.add_parser("install-hooks", help="wire the hook into Claude Code settings")
    i.add_argument("--project", metavar="DIR", help="write <DIR>/.claude/settings.json instead of ~/.claude")
    i.add_argument("--uninstall", action="store_true")
    m = sub.add_parser("mcp-wrap", help="run an MCP server behind the proxy: mcp-wrap --name X -- cmd args")
    m.add_argument("--name", required=True)
    m.add_argument("server", nargs=argparse.REMAINDER)
    h = sub.add_parser("hw", help="show the hardware profile and placement")
    h.add_argument("--json", action="store_true")
    d = sub.add_parser("decoys", help="agent tripwires")
    d.add_argument("action", choices=["plant", "list", "remove"])
    d.add_argument("folder", nargs="?")
    sub.add_parser("drill", help="run a scripted hijack through the live daemon")
    sub.add_parser("verify-log", help="check the hash chain of the watch log")
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        from . import server
        server.serve(open_browser=not a.no_browser, port=a.port)
        return 0
    if a.cmd == "hook":
        from . import hook
        return hook.main()
    if a.cmd == "install-hooks":
        from . import hook
        p = hook.install("project" if a.project else "user", a.project, a.uninstall)
        print(("Removed the hook from " if a.uninstall else "Hook installed in ") + p +
              ("" if a.uninstall else f"\n  command: {hook.command()}\n  backup:  {p}.sentinel-backup (if one existed)"
               "\nRestart Claude Code, and keep `python -m sentinelcore serve` running."))
        return 0
    if a.cmd == "mcp-wrap":
        from . import mcpproxy
        argv2 = a.server[1:] if a.server[:1] == ["--"] else a.server
        if not argv2:
            ap.error("give the MCP server command after --")
        return mcpproxy.main(a.name, argv2)
    if a.cmd == "hw":
        return _hw(a)
    if a.cmd == "decoys":
        from . import tripwire
        if a.action == "plant":
            if not a.folder:
                ap.error("decoys plant needs a folder (a project an agent works in)")
            for x in tripwire.plant(a.folder):
                print(f"  planted {x['path']}")
            print("Tell your team: these files are bait. Anyone (or anything) that opens them trips an alert.")
        elif a.action == "list":
            for x in tripwire.load()["decoys"]:
                print(f"  {x['path']}  (since {x['planted'][:10]})")
        else:
            for p in tripwire.remove(a.folder):
                print(f"  removed {p}")
        return 0
    if a.cmd == "drill":
        from . import hook
        try:
            r = hook._post("/api/drill", {}, timeout=10)
        except Exception:
            print("The daemon isn't running. Start it with: python -m sentinelcore serve")
            return 1
        for st in r["steps"]:
            print(f"  {st['event']:<17} {json.dumps(st['result'])[:160]}")
        print("Open the dashboard to see the session climb the ladder.")
        return 0
    if a.cmd == "verify-log":
        from . import watchlog
        r = watchlog.verify()
        print(("intact: " if r["ok"] else f"BROKEN at entry {r['broken_at']}: ") + f"{r['checked']} entries checked")
        return 0 if r["ok"] else 2
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
