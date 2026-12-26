"""Live check of the PCoIP studio transport before a Session Tools release.

Needs the user's go-ahead: it starts the PCoIP agent in studio Houdini from the
Mac checkout (`mcp_bridge_remote.py agent-test`: in memory, no files written)
and sends read-only commands. Prerequisites: studio Houdini with the relay
running (today's Start Studio Connection), and a Rust PCoIP session with
Sound > MCP Bridge, Uncompressed Audio and Use Microphone on.

Steps: relay online and the app's socket present (else stop, nothing started);
`check` (read-only: speaker volume, what plays into it, pw-cat); `agent-test`
(streaming route); 3 pings over PCoIP; get_context over PCoIP and over the relay;
a larger read (inspect_network /obj, depth 2) over PCoIP; the agent's counters.
--stop stops the agent at the end. The Rust app's own counters
(mcp_bridge_adpcm_dense, mcp_messages resend_requests/recovered, mcp_socket) are in
~/Library/Logs/Rust PCoIP/sessions.jsonl when the session ends.

    HOUDINI_SESSION_TOOLS=~/Documents/Codex/Houdini-Session-Tools-claude python3 -I mcp_bridge_live_check.py [--stop]
"""
import json
import os
import sys
import time

from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.environ.get("HOUDINI_SESSION_TOOLS", os.path.expanduser("~/Documents/Codex/Houdini-Session-Tools"))
# The relay credentials stay where they are (the Mac checkout's .runtime/studio.json),
# read in place; everything else comes from TOOLS (the code under test).
RELAY_CONFIG = Path(os.environ.get("HOUDINI_STUDIO_CHECKOUT",
                                   os.path.expanduser("~/Documents/Codex/Houdini-Session-Tools"))) / ".runtime/studio.json"
sys.path.insert(0, TOOLS)
sys.path.insert(0, HERE)
from houdini_session_tools import pcoip  # noqa: E402
from houdini_session_tools import relay  # noqa: E402
import mcp_bridge_remote as snippets  # noqa: E402  (the studio-side code strings)

_config_path = relay.config_path
relay.config_path = lambda role: RELAY_CONFIG if role == "studio" else _config_path(role)


def remote(mode):
    """One studio snippet over the relay (as mcp_bridge_remote.py runs it)."""
    if mode == "agent-test":
        package = os.path.join(TOOLS, "houdini_session_tools")
        sources = [(name, open(os.path.join(package, name + ".py"), encoding="utf-8").read())
                   for name in ("pcoip_protocol", "pcoip_agent")]
        code, key, label, read_only = ("SOURCES = %r\nTOKEN = %r\n" % (sources, pcoip.token()) + snippets.AGENT_TEST,
                                       "running", "Live test: start the PCoIP relay agent from the Mac checkout", False)
    else:
        code, key, label, read_only = {
            "check": (snippets.CHECK, "nodes", "Check PCoIP audio devices", True),
            "agent-status": (snippets.AGENT_STATUS, "running", "PCoIP relay agent status", True),
            "agent-stop": (snippets.AGENT_STOP, "running", "Stop the PCoIP relay agent", False)}[mode]
    payload = relay.call("execute_python", code=code, label=label, read_only=read_only, preserve_context=True)
    while isinstance(payload, dict) and "result" in payload and key not in payload and "error" not in payload:
        payload = payload["result"]
    return payload


def timed(function, *args, **kwargs):
    started = time.monotonic()
    value = function(*args, **kwargs)
    return value, time.monotonic() - started


def main():
    online = relay.Relay(relay.load_config("studio")).request("status").get("online")
    if not online or not pcoip.link_up():
        print("Not ready: studio relay online=%s, Rust PCoIP relay socket=%s. Nothing was started." % (
            online, pcoip.link_up()))
        return 1
    check = remote("check")
    out = check.get("nodes", {}).get("pcoip-virtual-out", {})
    print("check: speaker volumes %s, playing into it %s, pw-cat %s" % (
        out.get("channelVolumes"), check.get("into_speaker"), check.get("pw_cat")))
    started = remote("agent-test")
    if not started.get("running"):
        print("agent-test failed:", json.dumps(started)[:400])
        return 1
    print("agent: %s, route %s%s" % (started["agent"], started["route"],
                                     ", earlier agent stopped" if started.get("earlier_agent_stopped") else ""))
    # The app says when its return path (the Mac's microphone, started by the
    # PCoIP agent once the workstation records) is up.
    waited, state = time.monotonic(), pcoip.link_state()
    while state != ("on",) and time.monotonic() - waited < 15:
        time.sleep(0.5)
        state = pcoip.link_state()
    print("app return path: %s after %.1f s" % (" ".join(state or ("no socket",)) or "not reported",
                                                time.monotonic() - waited))
    if state != ("on",):
        print("The return path did not come up; stopping here (agent left running for inspection).")
        return 1
    for n in range(3):
        _, seconds = timed(pcoip.ping, timeout=20)
        print("ping %d over PCoIP: %.2f s" % (n + 1, seconds))
    value, seconds = timed(pcoip.call, "get_context")
    print("get_context over PCoIP: %.2f s, %d B JSON, target %s" % (seconds, len(json.dumps(value, default=str)),
                                                                    value.get("target") if isinstance(value, dict) else "?"))
    _, seconds = timed(relay.call, "get_context")
    print("get_context over the relay: %.2f s" % seconds)
    value, seconds = timed(pcoip.call, "inspect_network", path="/obj", depth=2, limit=150, offset=0)
    print("inspect_network /obj over PCoIP: %.2f s, %d B JSON" % (seconds, len(json.dumps(value, default=str))))
    status = remote("agent-status")
    print("agent counters:", json.dumps({key: status.get(key) for key in (
        "route", "frames", "crc_failures", "messages", "gaps", "repeats", "record_restarts", "play_restarts",
        "play_underruns", "volume_fixes", "counts", "last_error")}))
    if "--stop" in sys.argv:
        print("agent stopped:", remote("agent-stop").get("stopped"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
