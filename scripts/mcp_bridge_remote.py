"""Run the MCP bridge's workstation side through the studio bridge (IDEAS.md J8).

    mcp_bridge_remote.py check              [--connection studio]
    mcp_bridge_remote.py agent             [--connection studio]
    mcp_bridge_remote.py forward FILE.wav  [--connection studio]
    mcp_bridge_remote.py return [SECONDS]  [--connection studio]
    mcp_bridge_remote.py play [SECONDS]    [--connection studio]
    mcp_bridge_remote.py cleanup           [--connection studio]
    mcp_bridge_remote.py unity             [--connection studio]
    mcp_bridge_remote.py continuity        [--connection studio]
    mcp_bridge_remote.py agent-start       [--connection studio]
    mcp_bridge_remote.py agent-status      [--connection studio]
    mcp_bridge_remote.py agent-stop        [--connection studio]

Read-only:
- `check`: whether `pw-play`/`pw-record` are there, the PCoIP speaker and
  microphone nodes' state, mute and volumes, and which streams play into the
  speaker now (anything else mixing corrupts the forward path).
- `agent`: the agent config's audio lines (`pcoip.audio_bandwidth_limit`:
  default 512; L16 forward needs 1600+) and the agent log's audio encoder lines.

Change workstation state (need the user's go-ahead each time):
- `forward FILE.wav`: upload a local WAV and play it into pcoip-virtual-out at
  unity, so the agent encodes it to the Mac (the ADPCM forward path; make the
  WAV with `mcp_bridge_workstation.py --message … --wav`). The Mac reads it with
  Sound ▸ MCP Bridge on, into mcp-bridge-rx.jsonl.
- `return [SECONDS]` (default 6): record pcoip-virtual-in and measure the return
  path (Mac → workstation). Run the Mac with Sound ▸ MCP Bridge on and
  RUST_PCOIP_MCP_BRIDGE_RETURN_TEST=1 so it sends the known mono pattern; this
  aligns the recording to it and reports bit-exactness (is the L16 return path
  lossless?). nonzero=0 means the agent never started the client mic / nothing
  arrived.
- `play [SECONDS]`: the legacy L16-stereo forward pattern (only relevant if the
  agent is at audio_bandwidth_limit 1600+ so it sends L16, not ADPCM).
- `continuity` (read-only): re-read the last `return` recording and walk it
  sample by sample: runs where each sample is the pattern's next, and every
  break, as a jump in pattern index (+n = n samples missing, -n = repeated) or
  a sample that fits no neighbour (corrupted).
- `agent-status` (read-only) and `agent-stop`: Session Tools' PCoIP agent
  (`houdini_session_tools.pcoip_agent`, since 2026-10-12), and one left from the
  earlier `agent-start` (module `pcoip_mcp_bridge`). `agent-start` moved to
  Session Tools: `scripts/pcoip_bootstrap.py` once, then Start PCoIP Relay.
- `agent-test` (needs the user's go-ahead): before a Session Tools release, load
  the checkout's (`HOUDINI_SESSION_TOOLS`) pcoip_protocol and pcoip_agent into
  studio Houdini's memory and start the agent; no files written there.
- `unity`: set the PCoIP speaker (pcoip-virtual-out) to volume 1.0 on both
  channels and report before/after. Its volume is applied to the samples the
  agent encodes (capture 2026-10-11: left 0.0786, right 0 flattened the data),
  so the bridge needs unity. The user chose to leave it at 1.0.
- `cleanup`: stop the pw-play this script started (by its pid file, never
  other pw-play processes) and remove the temp files.

Uses the Houdini Session Tools client from its own checkout (never modified
here). Prints one JSON line; on failure prints {"error": ...} and exits 1.
"""
import base64
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# The workstation's files live in the hubs' one temporary folder inside the
# Session Tools install, .runtime/tmp/pcoip-diagnostics (artist, 2026-10-15:
# never /tmp, /var/tmp or /run/user; other users can read the shared ones, and
# a file there that is later played, read or used as a pid could be swapped).
PATHS = r'''
import os, stat
def _private_dir():
    try:
        from houdini_session_tools import private_temp
        path = private_temp.folder('pcoip-diagnostics')
    except (ImportError, AttributeError):
        import houdini_session_tools
        root = os.path.dirname(os.path.dirname(os.path.abspath(houdini_session_tools.__file__)))
        path = os.path.join(root, '.runtime', 'tmp', 'pcoip-diagnostics')
        os.makedirs(path, mode=0o700, exist_ok=True)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError('unsafe folder for the MCP bridge files: ' + path)
    return path
_PRIVATE = _private_dir()
WAV = os.path.join(_PRIVATE, 'pipe-pattern.wav')       # legacy L16 forward pattern
FWAV = os.path.join(_PRIVATE, 'forward.wav')           # uploaded forward WAV
REC = os.path.join(_PRIVATE, 'return.wav')             # return recording
PIDFILE = os.path.join(_PRIVATE, 'pw-play.pid')        # the pw-play this script started
'''

CHECK = r'''
import json, shutil, subprocess
result = {'pw_play': shutil.which('pw-play'), 'pw_record': shutil.which('pw-record'), 'nodes': {}, 'into_speaker': []}
try:
    dump = json.loads(subprocess.run(['pw-dump'], capture_output=True, text=True, timeout=10).stdout or '[]')
except Exception as error:
    dump = []
    result['error'] = '%s: %s' % (type(error).__name__, error)
speaker = None
for item in dump:
    info = item.get('info') or {}
    props = info.get('props') or {}
    name = props.get('node.name')
    if name in ('pcoip-virtual-out', 'pcoip-virtual-in'):
        if name == 'pcoip-virtual-out':
            speaker = item.get('id')
        params = (info.get('params') or {}).get('Props') or [{}]
        volumes = next((p for p in params if 'channelVolumes' in p), params[0])
        result['nodes'][name] = {
            'state': info.get('state'),
            'mute': volumes.get('mute'),
            'channelVolumes': volumes.get('channelVolumes'),
            'softVolumes': volumes.get('softVolumes'),
            'format': props.get('audio.format'), 'rate': props.get('audio.rate'),
        }
for item in dump:
    info = item.get('info') or {}
    if item.get('type', '').endswith('Link') and info.get('input-node-id') == speaker:
        source = next((n for n in dump if n.get('id') == info.get('output-node-id')), {})
        source_props = (source.get('info') or {}).get('props') or {}
        result['into_speaker'].append(source_props.get('application.name') or source_props.get('node.name'))
# Streaming (raw PCM through pipes, no WAV files): pw-cat's version and flags.
try:
    version = subprocess.run(['pw-cat', '--version'], capture_output=True, text=True, timeout=10)
    usage = subprocess.run(['pw-cat', '--help'], capture_output=True, text=True, timeout=10)
    text = usage.stdout + usage.stderr
    result['pw_cat'] = {'version': (version.stdout + version.stderr).strip()[-200:],
                        'raw': '--raw' in text, 'latency': '--latency' in text}
except Exception as error:
    result['pw_cat'] = {'error': '%s: %s' % (type(error).__name__, error)}
'''

AGENT = r'''
import glob, os, re
result = {'conf_audio': None, 'log_lines': [], 'log_files': []}
conf = '/etc/pcoip-agent/pcoip-agent.conf'
try:
    with open(conf, errors='replace') as handle:
        result['conf_audio'] = [line.strip() for line in handle if 'audio' in line.lower()]
except OSError as error:
    result['conf_audio'] = 'unreadable: %s' % error.strerror
pattern = re.compile(r'adjustQuality|Audio playback disabled|Using the .* encoder|audio_bandwidth_limit|AdpcmEncoder|input')
files = sorted(glob.glob('/var/log/pcoip-agent/*.log*'), key=lambda path: os.path.getmtime(path))[-6:]
for path in files:
    try:
        with open(path, errors='replace') as handle:
            hits = [line.rstrip()[:300] for line in handle if pattern.search(line)]
        result['log_files'].append([os.path.basename(path), len(hits)])
        result['log_lines'] += hits
    except OSError as error:
        result['log_files'].append([os.path.basename(path), 'unreadable: %s' % error.strerror])
result['log_lines'] = result['log_lines'][-40:]
'''

PLAY = r'''
import subprocess
path = write_pattern(WAV, SECONDS)
process = subprocess.Popen(play_command(path), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           start_new_session=True)
with open(PIDFILE, 'w') as handle:
    handle.write(str(process.pid))
result = {'pid': process.pid, 'path': path, 'seconds': SECONDS}
'''

FORWARD = r'''
import base64, subprocess
with open(FWAV, 'wb') as handle:
    handle.write(base64.b64decode(WAV_B64))
process = subprocess.Popen(play_command(FWAV), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           start_new_session=True)
with open(PIDFILE, 'w') as handle:
    handle.write(str(process.pid))
result = {'pid': process.pid, 'path': FWAV, 'bytes': len(base64.b64decode(WAV_B64))}
'''

RETURN = r'''
import collections, signal, struct, subprocess, time
# Stopped with SIGINT so pw-record finalizes the file; the data chunk is read
# directly (Python's wave rejects WAVE_FORMAT_EXTENSIBLE before 3.12, and a
# header left unfinished would claim no frames).
result = None
try:
    process = subprocess.Popen(['pw-record', '--target', 'pcoip-virtual-in', '--rate', '48000',
                                '--channels', '1', '--format', 's16', REC],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(SECONDS)
    process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill(); process.wait()
except Exception as error:
    result = {'error': 'record: %s: %s' % (type(error).__name__, error)}
if result is None:
    try:
        with open(REC, 'rb') as handle:
            data = handle.read()
        if data[:4] != b'RIFF' or data[8:12] != b'WAVE':
            raise ValueError('not a WAV file (%d bytes)' % len(data))
        at, raw = 12, None
        while at + 8 <= len(data):
            size = struct.unpack_from('<I', data, at + 4)[0]
            if data[at:at + 4] == b'data':
                raw = data[at + 8:]   # to the end, whatever size the header claims
                break
            at += 8 + size + (size & 1)
        if raw is None:
            raise ValueError('no WAV data chunk (%d bytes)' % len(data))
        samples = list(struct.unpack('<%dh' % (len(raw) // 2), raw[:len(raw) // 2 * 2]))
    except Exception as error:
        result = {'error': 'read: %s' % error}
    else:
        n = len(samples)
        nz = [i for i, s in enumerate(samples) if s != 0]
        result = {'recorded': n, 'nonzero': len(nz)}
        if nz:
            first, last = nz[0], nz[-1]
            active = samples[first:last + 1]
            votes = collections.Counter(((mono_index(s) - i) & 0xffff) for i, s in enumerate(active) if s != 0)
            base, hits = votes.most_common(1)[0]
            exact = sum(1 for i, s in enumerate(active) if s == mono_sample((base + i) & 0xffff))
            result.update({
                'active': len(active), 'align_votes': hits, 'bit_exact': exact,
                'bit_exact_pct': round(100.0 * exact / len(active), 3),
                'first': active[:8],
                'expected_first': [mono_sample((base + i) & 0xffff) for i in range(8)],
            })
'''

CONTINUITY = r'''
import collections, struct
with open(REC, 'rb') as handle:
    data = handle.read()
at, raw = 12, b''
while at + 8 <= len(data):
    size = struct.unpack_from('<I', data, at + 4)[0]
    if data[at:at + 4] == b'data':
        raw = data[at + 8:]; break
    at += 8 + size + (size & 1)
samples = list(struct.unpack('<%dh' % (len(raw) // 2), raw[:len(raw) // 2 * 2]))
nz = [i for i, s in enumerate(samples) if s != 0]
active = samples[nz[0]:nz[-1] + 1] if nz else []
index = [mono_index(s) for s in active]
follows = 0
jumps = collections.Counter()
corrupted = []
breaks = []
i = 1
while i < len(active):
    step = (index[i] - index[i - 1]) & 0xffff
    if step == 1:
        follows += 1
    elif i + 1 < len(active) and ((index[i + 1] - index[i - 1]) & 0xffff) == 2:
        corrupted.append((i, active[i], mono_sample((index[i - 1] + 1) & 0xffff)))
        follows += 1; i += 1; follows += 1
    else:
        jump = step - 1 if step < 0x8000 else step - 0x10000 - 1
        jumps[jump] += 1
        if len(breaks) < 20:
            breaks.append((i, jump))
    i += 1
gaps = [b - a for (a, _), (b, _) in zip(breaks, breaks[1:])]
result = {'active': len(active), 'continuous_pct': round(100.0 * follows / max(1, len(active) - 1), 4),
          'breaks': sum(jumps.values()), 'jump_counts': sorted(jumps.items(), key=lambda kv: -kv[1])[:12],
          'first_breaks': breaks, 'samples_between_first_breaks': gaps,
          'corrupted': len(corrupted), 'corrupted_examples': corrupted[:8],
          'zero_runs_inside': sum(1 for a, b in zip(active, active[1:]) if a == 0 and b == 0)}
'''

# The agent lives in Houdini Session Tools since 2026-10-12 (pcoip_agent; set up once
# by its scripts/pcoip_bootstrap.py, then its Start PCoIP Relay button). These read or
# stop it, and one left from the earlier agent-start (module pcoip_mcp_bridge).
AGENT_STATUS = r'''
import sys
module = sys.modules.get('houdini_session_tools.pcoip_agent')
legacy = sys.modules.get('pcoip_mcp_bridge')
result = module.status() if module is not None else {'running': False, 'installed': False}
result['earlier_agent_running'] = bool(legacy is not None and getattr(legacy, 'AGENT', None) is not None)
'''

# Live test before a Session Tools release: the checkout's (HOUDINI_SESSION_TOOLS)
# pcoip_protocol and pcoip_agent are loaded into studio Houdini's memory as
# houdini_session_tools.* modules (no files written) and the agent started with
# the Mac's token; the workstation's installed Session Tools is untouched.
AGENT_TEST = r'''
import sys, types
from pathlib import Path
import houdini_session_tools
legacy = sys.modules.get('pcoip_mcp_bridge')
if legacy is not None and hasattr(legacy, 'stop'):
    legacy.stop()
for name, source in SOURCES:
    full = 'houdini_session_tools.' + name
    previous = sys.modules.get(full)
    if previous is not None and hasattr(previous, 'stop'):
        previous.stop()
    module = types.ModuleType(full)
    module.__package__ = 'houdini_session_tools'
    module.__file__ = '<live test: %s>' % name
    sys.modules[full] = module
    exec(compile(source, full, 'exec'), module.__dict__)
agent = sys.modules['houdini_session_tools.pcoip_agent']
status = agent.start(str(Path(houdini_session_tools.__file__).resolve().parents[1]), token=TOKEN)
result = {'running': status['running'], 'route': status['route'], 'agent': status['agent'],
          'earlier_agent_stopped': legacy is not None}
'''

AGENT_STOP = r'''
import sys
stopped = []
for name in ('houdini_session_tools.pcoip_agent', 'pcoip_mcp_bridge'):
    module = sys.modules.get(name)
    if module is not None and module.stop():
        stopped.append(name)
result = {'running': False, 'stopped': stopped}
'''

UNITY = r'''
import json, shutil, subprocess
def speaker():
    dump = json.loads(subprocess.run(['pw-dump'], capture_output=True, text=True, timeout=10).stdout or '[]')
    for item in dump:
        info = item.get('info') or {}
        if (info.get('props') or {}).get('node.name') == 'pcoip-virtual-out':
            params = (info.get('params') or {}).get('Props') or [{}]
            volumes = next((p for p in params if 'channelVolumes' in p), params[0])
            return item.get('id'), volumes.get('channelVolumes'), volumes.get('mute')
    return None, None, None
node, before, mute = speaker()
result = {'node': node, 'before': before, 'mute_before': mute}
if node is None:
    result['error'] = 'pcoip-virtual-out not found'
else:
    if shutil.which('wpctl'):
        command = ['wpctl', 'set-volume', str(node), '1.0']
    else:
        command = ['pw-cli', 'set-param', str(node), 'Props', '{ channelVolumes: [ 1.0, 1.0 ] }']
    done = subprocess.run(command, capture_output=True, text=True, timeout=10)
    result.update({'command': command[0], 'returncode': done.returncode, 'stderr': done.stderr.strip()[:300]})
    result['after'] = speaker()[1]
'''

CLEANUP = r'''
import os, signal
# Only the pw-play this script started (its pid file), and only if it is still pw-play.
stopped = False
try:
    with open(PIDFILE) as handle:
        pid = int(handle.read().strip())
    with open('/proc/%d/cmdline' % pid, 'rb') as handle:
        if b'pw-play' in handle.read().split(b'\0')[0]:
            os.kill(pid, signal.SIGTERM); stopped = True
except (OSError, ValueError):
    pass
removed = []
for path in (WAV, FWAV, REC, PIDFILE):
    if os.path.exists(path):
        os.remove(path); removed.append(path)
result = {'stopped': stopped, 'removed': removed}
'''


def pattern_source():
    """The pattern module (mix/frame/mono helpers) without its command-line part."""
    with open(os.path.join(HERE, 'mcp_bridge_pattern.py'), encoding='utf-8') as source:
        return source.read().split('\nif __name__ == "__main__":')[0]


def main():
    arguments = sys.argv[1:]
    modes = ('check', 'agent', 'forward', 'return', 'play', 'cleanup', 'unity', 'continuity',
             'agent-start', 'agent-status', 'agent-stop', 'agent-test')
    mode = arguments[0] if arguments and arguments[0] in modes else None
    connection, positional, rest = 'studio', [], arguments[1:]
    while rest:
        argument = rest.pop(0)
        if argument == '--connection':
            connection = rest.pop(0) if rest else None
        elif not argument.startswith('--'):
            positional.append(argument)
    if mode is None or connection not in ('studio', 'local'):
        print(json.dumps({'error': 'usage: mcp_bridge_remote.py check|agent|forward FILE|return [SECONDS]|play [SECONDS]|cleanup|unity|continuity|agent-start|agent-status|agent-stop [--connection studio|local]'}))
        return 1
    tools = os.environ.get('HOUDINI_SESSION_TOOLS', os.path.expanduser('~/Documents/Codex/Houdini-Session-Tools'))
    sys.path.insert(0, tools)
    try:
        from houdini_session_tools.client import call_connection

        def run(code, label, key, read_only=False):
            response = call_connection(connection, 'execute_python', code=code, label=label,
                                       read_only=read_only, preserve_context=True)
            payload = response
            while isinstance(payload, dict) and 'result' in payload and key not in payload and 'error' not in payload:
                payload = payload['result']
            if not isinstance(payload, dict) or (key not in payload and 'error' not in payload):
                raise RuntimeError('unexpected reply from Houdini: %r' % (response,))
            return payload

        if mode == 'check':
            payload = run(CHECK, 'Check PCoIP audio devices', 'nodes', read_only=True)
        elif mode == 'agent':
            payload = run(AGENT, 'Read PCoIP agent audio settings', 'conf_audio', read_only=True)
        elif mode == 'play':
            seconds = float(positional[0]) if positional else 20.0
            code = pattern_source() + PATHS + 'SECONDS = %r\n' % seconds + PLAY
            payload = run(code, 'Play MCP bridge L16 pattern (Rust PCoIP)', 'pid')
        elif mode == 'forward':
            if not positional:
                print(json.dumps({'error': 'forward needs a WAV path'})); return 1
            with open(positional[0], 'rb') as handle:
                wav_b64 = base64.b64encode(handle.read()).decode('ascii')
            code = pattern_source() + PATHS + 'WAV_B64 = %r\n' % wav_b64 + FORWARD
            payload = run(code, 'Play MCP bridge forward audio (Rust PCoIP)', 'pid')
        elif mode == 'return':
            seconds = float(positional[0]) if positional else 6.0
            code = pattern_source() + PATHS + 'SECONDS = %r\n' % seconds + RETURN
            payload = run(code, 'Record and measure the MCP bridge return path (Rust PCoIP)', 'recorded')
        elif mode == 'agent-start':
            print(json.dumps({'error': 'moved to Houdini Session Tools: run its scripts/pcoip_bootstrap.py once '
                                       '(over the relay), then use Start PCoIP Relay on the workstation'}))
            return 1
        elif mode == 'agent-test':
            from houdini_session_tools import pcoip
            package = os.path.join(tools, 'houdini_session_tools')
            sources = [(name, open(os.path.join(package, name + '.py'), encoding='utf-8').read())
                       for name in ('pcoip_protocol', 'pcoip_agent')]
            code = 'SOURCES = %r\nTOKEN = %r\n' % (sources, pcoip.token()) + AGENT_TEST
            payload = run(code, 'Live test: start the PCoIP relay agent from the Mac checkout', 'running')
        elif mode == 'agent-status':
            payload = run(AGENT_STATUS, 'PCoIP MCP bridge agent status (Rust PCoIP)', 'running', read_only=True)
        elif mode == 'agent-stop':
            payload = run(AGENT_STOP, 'Stop the PCoIP MCP bridge agent (Rust PCoIP)', 'running')
        elif mode == 'continuity':
            code = pattern_source() + PATHS + CONTINUITY
            payload = run(code, 'Analyze the MCP bridge return recording (Rust PCoIP)', 'active', read_only=True)
        elif mode == 'unity':
            payload = run(UNITY, 'Set the PCoIP speaker to unity volume (Rust PCoIP MCP bridge)', 'node')
        else:
            payload = run(PATHS + CLEANUP,
                          'Remove MCP bridge temp files (Rust PCoIP)', 'removed')
        print(json.dumps(payload))
        return 1 if 'error' in payload else 0
    except Exception as error:  # Offline bridge, relay timeout, permissions.
        print(json.dumps({'error': '%s: %s' % (type(error).__name__, error)}))
        return 1


if __name__ == '__main__':
    sys.exit(main())
