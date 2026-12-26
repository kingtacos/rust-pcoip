"""PCoIP MCP bridge: the wire protocol (framing, encoder model, dense coding, readers).

Moved to Houdini Session Tools on 2026-10-12 (houdini_session_tools/pcoip_protocol.py,
the single source). This name stays for older notes and command lines: importing
it gives that module, running it runs that module's command line.
"""
import os
import runpy
import sys

TOOLS = os.environ.get("HOUDINI_SESSION_TOOLS", os.path.expanduser("~/Documents/Codex/Houdini-Session-Tools"))
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)
if __name__ == "__main__":
    runpy.run_module("houdini_session_tools.pcoip_protocol", run_name="__main__")
else:
    import importlib
    sys.modules[__name__] = importlib.import_module("houdini_session_tools.pcoip_protocol")
