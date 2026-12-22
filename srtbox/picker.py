"""The macOS window for choosing folders and files. Hermes lets a plugin ask only for a folder, so the window is opened from here,
on the computer the gateway runs on, by macOS' own osascript. What the user picks is only named: opening it is a separate step."""
from __future__ import annotations

import json
import subprocess
import threading
from pathlib import Path

from .lang import T
from .policy import PolicyError

SECONDS = 600  # the pane waits a little longer (desktop/plugin.js)
_open = threading.Lock()
_SCRIPT = """
ObjC.import('AppKit')
// A link or a Finder alias is returned as it is, together with what it leads to: a command may have made it.
function both(url) {
  const target = $.NSURL.URLByResolvingAliasFileAtURLOptionsError(url, $.NSURLBookmarkResolutionWithoutUI | $.NSURLBookmarkResolutionWithoutMounting, null)
  return [url.path.js, target.isNil() ? url.path.js : target.path.js]
}
function run(argv) {
  const app = $.NSApplication.sharedApplication, panel = $.NSOpenPanel.openPanel
  app.setActivationPolicy($.NSApplicationActivationPolicyAccessory)
  panel.canChooseFiles = panel.canChooseDirectories = panel.canCreateDirectories = true
  panel.allowsMultipleSelection = true
  panel.resolvesAliases = false
  panel.message = argv[0]
  panel.prompt = argv[1]
  panel.level = $.NSModalPanelWindowLevel  // above the Hermes window
  app.activateIgnoringOtherApps(true)
  return panel.runModal == $.NSModalResponseOK ? JSON.stringify(ObjC.unwrap(panel.URLs).map(both)) : ''
}
"""


def pick() -> list[tuple[Path, Path]]:
    """Each folder or file the user chose and what it leads to, the same for anything but a link. Empty when the window was closed."""
    if not _open.acquire(blocking=False):
        raise PolicyError(T("окно выбора уже открыто", "the window for choosing is already open"))
    try:
        done = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", _SCRIPT, T("Папки и файлы, которые откроются чату", "Folders and files to open to the chat"),
                               T("Выбрать", "Choose")], capture_output=True, text=True, timeout=SECONDS)
    except subprocess.TimeoutExpired:
        return []
    except OSError as exc:
        raise PolicyError(f"the window for choosing did not open: {exc}") from None
    finally:
        _open.release()
    if done.returncode:
        raise PolicyError(f"the window for choosing did not open: {done.stderr.strip()[:200]}")
    return [(Path(chosen), Path(target)) for chosen, target in json.loads(done.stdout)] if done.stdout.strip() else []
