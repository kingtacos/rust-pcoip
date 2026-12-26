"""Ask a running Houdini what is on screen (IDEAS.md G1, G3).

    houdini_context.py panes   [--connection studio|local]
    houdini_context.py pointer [--connection studio|local]
    houdini_context.py stop    [--connection studio]
    houdini_context.py onscreen [--connection studio]

`panes` prints every visible pane tab's type and screen rectangle in physical
pixels (a scene viewer also its 3D view without toolbars, `view`) — on the studio box these are remote-desktop pixels, the coordinates
the Rust PCoIP client already sends the pointer in. `pointer` adds what is
under the mouse pointer: the pane, and in a network editor the node (or other
item) there, plus the selection and frame, for the Claude overlay. `stop` switches the studio connection off (used when
the PCoIP client quits) by calling Session Tools' own `remote.stop()`, which
finishes the current request, tells the relay and removes the green dot.
`onscreen` (IDEAS.md I10, Displays ▸ Keep Houdini on Screen) brings Houdini
windows that a display change left mostly off-screen back onto the nearest
remote display: first a read-only check, then — only when a window is off
screen — one call that moves (and if needed shrinks) just those windows.
Window placement only; window titles are not reported.

`panes`/`pointer` are read-only: one `execute_python` call with read_only=True through the Houdini
Session Tools client, imported from its own checkout (never modified here;
it holds the connection configuration). Prints one JSON line; on failure
prints {"error": ...} and exits 1.
"""
import json
import os
import sys

SNIPPET = r'''
from PySide6 import QtCore, QtGui, QtWidgets

def kind(tab):
    return str(tab.type()).rsplit('.', 1)[-1]

def ratio_at(rect):
    screen = QtWidgets.QApplication.screenAt(rect.center()) or QtWidgets.QApplication.primaryScreen()
    return screen.devicePixelRatio() if screen else 1.0

def scaled(rect, r):
    return [round(rect.x() * r), round(rect.y() * r), round(rect.width() * r), round(rect.height() * r)]

# Houdini draws each 3D view in a widget named RE_GLDrawable (other panes
# use it too); a scene viewer's 'view' is the union of those inside it,
# without the pane's toolbars (the live Dock icon shows it).
drawables = None

def view_of(rect):
    global drawables
    if drawables is None:
        drawables = []
        for widget in QtWidgets.QApplication.allWidgets():
            if widget.objectName() == 'RE_GLDrawable' and widget.isVisible():
                drawables.append(QtCore.QRect(widget.mapToGlobal(QtCore.QPoint(0, 0)), widget.size()))
    inside = [area for area in drawables if rect.contains(area)]
    if not inside:
        return None
    union = inside[0]
    for area in inside[1:]:
        union = union.united(area)
    return union

panes = []
for tab in hou.ui.paneTabs():
    if not tab.isCurrentTab():
        continue
    try:
        rect = tab.qtScreenGeometry()
    except Exception:
        continue
    r = ratio_at(rect)
    pane = {'type': kind(tab), 'name': tab.name(), 'rect': scaled(rect, r)}
    if tab.type() == hou.paneTabType.SceneViewer:
        view = view_of(rect)
        if view is not None:
            pane['view'] = scaled(view, r)
    panes.append(pane)
result = {'panes': panes}

def node_at(tab, point):
    # Qt reports the cursor and pane in logical points; the network editor's
    # screen space is physical pixels from the pane's bottom-left corner
    # (2x on a Retina screen), so scale by the screen's pixel ratio.
    rect = tab.qtScreenGeometry()
    r = ratio_at(rect)
    here = hou.Vector2((point.x() - rect.x()) * r, (rect.y() + rect.height() - point.y()) * r)
    found = tab.networkItemsInBox(here - hou.Vector2(4, 4), here + hou.Vector2(4, 4), for_select=True)
    for item, part, _index in found:
        if isinstance(item, hou.Node):
            return {'node': item.path(), 'node_type': item.type().name(), 'part': part}
    return {}

if MODE == 'pointer':
    point = QtGui.QCursor.pos()
    tab = hou.ui.paneTabUnderCursor()
    under = {'pane': kind(tab) if tab is not None else None}
    if tab is not None and tab.type() == hou.paneTabType.NetworkEditor:
        under['network'] = tab.pwd().path()
        under.update(node_at(tab, point))
    elif tab is not None and tab.type() == hou.paneTabType.Parm:
        node = tab.currentNode()
        under['parameters_of'] = node.path() if node is not None else None
    result['pointer'] = under
    result['selected'] = [node.path() for node in hou.selectedNodes()][:20]
    result['frame'] = hou.frame()
'''


ONSCREEN = r'''
from PySide6 import QtCore, QtWidgets

app = QtWidgets.QApplication.instance()
screens = [screen.availableGeometry() for screen in app.screens()]

def area(rect):
    return 0 if rect.isEmpty() else rect.width() * rect.height()

def offscreen(rect):
    # Mostly off every screen, or its title bar out of reach.
    shown = sum(area(rect.intersected(screen)) for screen in screens)
    title = QtCore.QRect(rect.x(), rect.y(), rect.width(), 24)
    grabbable = any(
        part.width() >= min(100, rect.width()) and part.height() >= 8
        for part in (title.intersected(screen) for screen in screens)
    )
    return shown < 0.6 * area(rect) or not grabbable

def target(rect):
    best = max(screens, key=lambda screen: area(rect.intersected(screen)))
    if area(rect.intersected(best)) == 0:
        centre = rect.center()
        best = min(screens, key=lambda screen: (screen.center() - centre).manhattanLength())
    return best

main = hou.qt.mainWindow()
windows = []
for widget in app.topLevelWidgets():
    if not widget.isWindow() or not widget.isVisible() or widget.isMinimized():
        continue
    if widget.windowType() not in (QtCore.Qt.Window, QtCore.Qt.Dialog):
        continue
    frame = widget.frameGeometry()
    if frame.width() < 80 or frame.height() < 60 or not screens:
        continue
    entry = {'main': widget is main, 'rect': [frame.x(), frame.y(), frame.width(), frame.height()],
             'offscreen': offscreen(frame)}
    if entry['offscreen'] and MOVE:
        screen = target(frame)
        if widget.isMaximized() or widget.isFullScreen():
            state = widget.windowState()
            widget.showNormal()
            widget.setGeometry(screen)
            widget.setWindowState(state)
        else:
            # Frame margins (window-manager title bar and borders).
            margin_w, margin_h = frame.width() - widget.width(), frame.height() - widget.height()
            width, height = min(frame.width(), screen.width()), min(frame.height(), screen.height())
            if (width, height) != (frame.width(), frame.height()):
                widget.resize(max(200, width - margin_w), max(150, height - margin_h))
            x = min(max(frame.x(), screen.x()), screen.x() + screen.width() - width)
            y = min(max(frame.y(), screen.y()), screen.y() + screen.height() - height)
            widget.move(x, y)
        moved = widget.frameGeometry()
        entry['moved_to'] = [moved.x(), moved.y(), moved.width(), moved.height()]
    windows.append(entry)
result = {'screens': [[s.x(), s.y(), s.width(), s.height()] for s in screens], 'windows': windows,
          'offscreen': sum(1 for entry in windows if entry['offscreen'])}
'''


STOP = r'''
from houdini_session_tools import remote
was = remote._agent is not None and not remote._agent.stopped.is_set()
remote.stop()
result = {'stopped': was}
'''


def main():
    arguments = sys.argv[1:]
    mode = arguments[0] if arguments and arguments[0] in ('panes', 'pointer', 'stop', 'onscreen') else None
    connection = 'studio'
    if '--connection' in arguments:
        connection = arguments[arguments.index('--connection') + 1]
    if mode is None or connection not in ('studio', 'local'):
        print(json.dumps({'error': 'usage: houdini_context.py panes|pointer|stop|onscreen [--connection studio|local]'}))
        return 1
    tools = os.environ.get('HOUDINI_SESSION_TOOLS',
                           os.path.expanduser('~/Documents/Codex/Houdini-Session-Tools'))
    sys.path.insert(0, tools)
    try:
        from houdini_session_tools.client import call_connection
        if mode == 'stop':
            # Not read-only: it changes the connection state (not the scene).
            response = call_connection(connection, 'execute_python', code=STOP,
                                       label='Stop studio connection (client closed)', preserve_context=True)
            payload = response
            while isinstance(payload, dict) and 'result' in payload and 'stopped' not in payload:
                payload = payload['result']
            print(json.dumps(payload if isinstance(payload, dict) else {'stopped': None}))
            return 0
        if mode == 'onscreen':
            def windows(move):
                # The check is read-only; the move (window placement, not the
                # scene) runs only when something is off screen, so Houdini's
                # undo history gets no empty steps.
                response = call_connection(connection, 'execute_python', code="MOVE = %r\n" % move + ONSCREEN,
                                           label='Keep Houdini on screen (displays changed)',
                                           read_only=not move, preserve_context=True)
                payload = response
                while isinstance(payload, dict) and 'result' in payload and 'windows' not in payload:
                    payload = payload['result']
                if not isinstance(payload, dict) or 'windows' not in payload:
                    raise RuntimeError('unexpected reply from Houdini')
                return payload
            payload = windows(False)
            if payload['offscreen']:
                payload = windows(True)
                payload['moved'] = sum(1 for entry in payload['windows'] if 'moved_to' in entry)
            print(json.dumps(payload))
            return 0
        response = call_connection(connection, 'execute_python', code="MODE = %r\n" % mode + SNIPPET,
                                   label='Read pane layout', read_only=True, preserve_context=True)
        # The read-only path wraps the snippet's output as {'result': {'output', 'result'}}.
        payload = response
        while isinstance(payload, dict) and 'result' in payload and 'panes' not in payload:
            payload = payload['result']
        if not isinstance(payload, dict) or 'panes' not in payload:
            raise RuntimeError('unexpected reply from Houdini')
        print(json.dumps(payload))
        return 0
    except Exception as error:  # Offline bridge, relay timeout, permissions.
        print(json.dumps({'error': '%s: %s' % (type(error).__name__, error)}))
        return 1


if __name__ == '__main__':
    sys.exit(main())
