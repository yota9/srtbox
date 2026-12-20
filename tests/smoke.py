import os, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stub_agent as S
S.write_config({})
import run_agent  # may restart this interpreter for a new data root
root = Path(tempfile.mkdtemp(prefix=".srtbox-test-", dir=Path.home())).resolve(); proj = root / "proj"; proj.mkdir(); (root / "secret").write_text("TOPSECRET")
(proj / "a.txt").write_text("hello\n")
S.write_config({}); os.chdir(proj); os.environ["TERMINAL_CWD"] = str(proj)
try:
    m = S.Model(); a = S.make_agent(m, "smoke")
    for r in S.run(m, a, ("terminal", {"command": "pwd; cat a.txt; echo made > b.txt"}), ("terminal", {"command": "cat ../secret; ls ~/.ssh"}), ("read_file", {"path": str(proj / "a.txt")}),
                   ("write_file", {"path": str(root / "x"), "content": "x"}), ("terminal", {"command": "curl -sS -m 5 https://github.com"}), ("execute_code", {"code": "print(6*7)"})): print("->", str(r)[:420])
    print("files:", sorted(os.listdir(proj)), sorted(os.listdir(root)))
finally:
    shutil.rmtree(root, ignore_errors=True); sys.stdout.flush(); os._exit(0)
