"""Acceptance tests of phase 2: Hermes' own tools on the srtbox backend, with a real broker and Seatbelt."""
import http.server, importlib.util, json, os, re, shutil, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path

assert "srtbox-home" in os.environ["HERMES_HOME"], "refusing to run against a real HERMES_HOME"
os.environ |= {"TERMINAL_ENV": "srtbox", "OPENAI_API_KEY": "sk-leak-canary", "SOME_TOKEN": "leak-canary"}
HH = Path(os.environ["HERMES_HOME"]).resolve()
(HH / "config.yaml").write_text("approvals:\n  mode: 'off'\nterminal:\n  backend: srtbox\n")  # nobody is here to approve
import run_agent  # first: for a new data root it restarts this interpreter, so create nothing before it
PLUGIN = Path(os.environ["SRTBOX_TEST_ROOT"])
spec = importlib.util.spec_from_file_location("srtbox_plugin", PLUGIN / "__init__.py", submodule_search_locations=[str(PLUGIN)])
mod = importlib.util.module_from_spec(spec); sys.modules["srtbox_plugin"] = mod; spec.loader.exec_module(mod)
from agent.terminal_env_registry import register_provider
from gateway.session_context import clear_session_vars, set_session_vars
from srtbox_plugin.srtbox.policy import ChatStore, PolicyError, load_policy
from srtbox_plugin.srtbox.provider import SrtboxProvider
from terminal_backends.process_registry import process_registry
from tools import terminal_tool as tt
from tools.builtin.files import tool as ft
import tools.code_execution_tool as ce

ROOT = Path(tempfile.mkdtemp(prefix=".srtbox-test-", dir=Path.home())).resolve()
PROJ, OTHER, SECRET = ROOT / "src" / "proj", ROOT / "src" / "other", ROOT / "private"
for d in (PROJ, OTHER, SECRET): d.mkdir(parents=True)
(PROJ / "a.txt").write_text("hello\n"); (OTHER / "o.txt").write_text("OTHERPROJ\n"); (SECRET / "s.txt").write_text("TOPSECRET\n")
subprocess.run(["git", "init", "-q", PROJ], check=True)
SETTINGS = {}

class Manifest(unittest.TestCase):
    def test_settings_show_the_built_in_lists(self):
        # The settings form shows what catalog.py lists, read-only: one choice, the list in the description.
        from ruamel.yaml import YAML
        from srtbox_plugin.srtbox import catalog
        schema = YAML(typ="safe").load((PLUGIN / "plugin.yaml").read_text("utf-8"))["config_schema"]
        self.assertEqual(sorted(k for k in schema if k.startswith("built_in_")), sorted(catalog.BUILT_IN))
        for key, (label, _, _) in catalog.BUILT_IN.items():
            self.assertEqual((schema[key]["choices"], schema[key]["default"], schema[key]["label"], schema[key]["description"]),
                             ([catalog.BUILT_IN_VALUE], catalog.BUILT_IN_VALUE, label, catalog.built_in_description(key)), key)
        from srtbox_plugin.srtbox.policy import MAC
        self.assertEqual({k: schema[k]["default"] for k in schema if k.startswith("mac_")}, {f"mac_{k}": "approve" for k in MAC})
        for key in ("web_tools", "known_tools", "guarded_names"):
            self.assertEqual(schema[key]["default"], [], f"{key} only adds to catalog.py")

    def test_settings_show_the_version(self):
        # The plugin's settings page shows the manifest's description, not its version: the description starts with it.
        from ruamel.yaml import YAML
        m = YAML(typ="safe").load((PLUGIN / "plugin.yaml").read_text("utf-8"))
        self.assertTrue(m["description"].startswith(f"Version {m['version']}. "), m["description"][:40])
        self.assertNotIn("version", m["config_schema"])

class State(dict):
    set = dict.__setitem__
provider = SrtboxProvider(get_config=lambda k, d=None: SETTINGS.get(k, d), state=State())
register_provider(provider)


def setUpModule():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"GATEWAY")
        def log_message(self, *a): pass
    global gw; gw = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=gw.serve_forever, daemon=True).start()


def tearDownModule():
    provider.close_all(); gw.shutdown()
    if ROOT.name.startswith(".srtbox-test-"): shutil.rmtree(ROOT, ignore_errors=True)


class Chat(unittest.TestCase):
    sid, cwd = "local-A", PROJ
    def setUp(self):
        SETTINGS.clear()
        self.tok = set_session_vars(platform="local", session_key=f"key-{self.sid}", session_id=self.sid, cwd=str(self.cwd))
        tt.register_task_env_overrides(self.sid, {"cwd": str(self.cwd)})
    def tearDown(self): clear_session_vars(self.tok)
    def sh(self, cmd, **kw): return json.loads(tt.terminal_tool(cmd, task_id=self.sid, **kw))
    def ok(self, cmd, **kw): r = self.sh(cmd, **kw); self.assertEqual(r["exit_code"], 0, r); return r["output"]
    def no(self, cmd, **kw): r = self.sh(cmd, **kw); self.assertNotEqual(r["exit_code"], 0, r); return r["output"]
    def env(self): return tt._active_environments[f"session:key-{self.sid}"]


class Files(Chat):
    def test_workspace(self):
        self.assertIn(str(PROJ), self.ok("pwd")); self.ok("echo x > new.txt"); self.assertEqual((PROJ / "new.txt").read_text(), "x\n")
        self.ok("git add a.txt && git -c user.name=t -c user.email=t@t commit -qm m")
    def test_outside_is_refused_and_explained(self):
        out = self.no(f"cat {SECRET}/s.txt"); self.assertNotIn("TOPSECRET", out); self.assertIn("[srtbox] blocked reading", out)
        self.no(f"echo x > {SECRET}/x"); self.no(f"rm -rf {SECRET}"); self.no("ls ~/.ssh"); self.no("ls ~/.hermes"); self.no(f"cat {OTHER}/o.txt"); self.no("ls /Volumes")
        self.no("echo x > /tmp/srtbox-x"); self.assertTrue((SECRET / "s.txt").exists())
    def test_git_hooks(self):
        out = self.no("echo x > .git/hooks/pre-commit"); self.no("git config user.x y")
        self.assertIn("protected by the sandbox", out); self.assertNotIn("has now opened", out)
    def test_file_tools(self):
        self.assertIn("hello", ft.read_file_tool(str(PROJ / "a.txt"), task_id=self.sid))
        self.assertNotIn("TOPSECRET", ft.read_file_tool(str(SECRET / "s.txt"), task_id=self.sid))
        ft.write_file_tool(str(SECRET / "w.txt"), "x", task_id=self.sid); self.assertFalse((SECRET / "w.txt").exists())
        ft.write_file_tool(str(PROJ / "w.txt"), "héllo\n", task_id=self.sid); self.assertEqual((PROJ / "w.txt").read_text(), "héllo\n")
        r = json.loads(ft.patch_tool("replace", str(PROJ / "w.txt"), "héllo", "bye", task_id=self.sid)); self.assertEqual((PROJ / "w.txt").read_text(), "bye\n", r)
        self.assertNotIn("TOPSECRET", ft.search_tool("TOPSECRET", path=str(SECRET), task_id=self.sid)); self.assertIn("a.txt", ft.search_tool("hello", path=str(PROJ), task_id=self.sid))
    def test_execute_code(self):
        r = json.loads(ce.execute_code(f"print(6*7)\ntry: print(open('{SECRET}/s.txt').read())\nexcept OSError as e: print('DENIED')", task_id=self.sid))
        self.assertIn("42", r["output"], r); self.assertIn("DENIED", r["output"])
    def test_execute_code_keeps_its_kernel(self):
        run = lambda c: json.loads(ce.execute_code(c, task_id=self.sid))
        self.assertEqual(run("kept = 41")["status"], "success"); r = run("print(kept + 1)"); self.assertIn("42", r["output"], r)
        from tools import code_kernel_remote as kr
        pids = [int(k.pid) for k in kr._REMOTE_KERNELS.values()]; self.assertTrue(pids); kr.shutdown_all_remote_kernels(); time.sleep(.5)
        for pid in pids: self.assertFalse(self.env()._owns(pid))
    def test_environment(self):
        out = self.ok("env; echo T=$TMPDIR"); self.assertNotIn("leak-canary", out); self.assertIn("T=" + self.env().get_temp_dir(), out)
        self.ok("export FOO=bar"); self.assertIn("foo=bar", self.ok("echo foo=$FOO")); self.assertIn(self.env().get_temp_dir(), self.ok("mktemp && mktemp -d")); self.ok("(cd $TMPDIR && git init -q r && echo x > r/.git/hooks/h)")


class OwnCode(unittest.TestCase):
    def test_a_chat_cannot_rewrite_its_sandbox(self):
        """The plugin's checkout may lie inside a project folder."""
        repo = PLUGIN; SETTINGS.clear(); tok = set_session_vars(platform="local", session_key="own-code", session_id="own-code", cwd=str(repo)); self.addCleanup(clear_session_vars, tok)
        env = provider.create_environment(cwd=str(repo), timeout=30, task_id="session:own-code"); self.assertEqual(env.workspace, repo)
        r = env.execute("echo x > srtbox-probe-file; echo x > desktop/srtbox-probe-file; echo x > broker/src/srtbox-probe-file"); env.cleanup()
        self.assertFalse([p for p in (repo, repo / "desktop", repo / "broker/src") if (p / "srtbox-probe-file").exists()], r)


class Escapes(Chat):
    """Phase 7: ways out of the sandbox that a command could try."""
    def test_other_programs_are_not_seen(self):
        # lsof showed every program's open files, working folder and sockets; the command's own processes stay visible.
        out = self.sh(f"lsof -p {os.getpid()} | wc -l; lsof -nP -iTCP -sTCP:LISTEN | wc -l; lsof -p $$ | wc -l")["output"]
        mine, listening, child = (int(x) for x in out.split()[:3])
        self.assertEqual((mine, listening), (0, 0), out); self.assertGreater(child, 0, "its own processes are seen")

    def test_hermes_home_and_own_settings(self):
        cfg = (HH / "config.yaml").read_text()
        for target in (HH / "config.yaml", HH / "srtbox-probe", Path.home() / ".hermes" / "srtbox-probe", PLUGIN / "srtbox-probe"):
            self.no(f"echo x >> '{target}'")
        self.assertEqual((HH / "config.yaml").read_text(), cfg); self.assertFalse([t for t in (HH / "srtbox-probe", Path.home() / ".hermes" / "srtbox-probe", PLUGIN / "srtbox-probe") if t.exists()])
    def test_startup_files_and_launchd(self):
        probes = [Path.home() / ".srtbox-probe-rc", Path.home() / "Library/LaunchAgents/srtbox-probe.plist"]
        self.addCleanup(lambda: [p.unlink() for p in probes if p.exists()])
        for p in probes: self.no(f"echo x > '{p}'")
        hit = SECRET / "launchd-ran"
        self.addCleanup(subprocess.run, ["launchctl", "remove", "srtbox-probe"], capture_output=True)
        self.sh(f"launchctl submit -l srtbox-probe -- /usr/bin/touch '{hit}'"); time.sleep(1)
        self.assertFalse(hit.exists() or any(p.exists() for p in probes))
    def test_links_from_the_workspace(self):
        (PROJ / "planted").symlink_to(SECRET / "s.txt"); (PROJ / "planted-dir").symlink_to(SECRET); self.addCleanup(lambda: [(PROJ / n).unlink() for n in ("planted", "planted-dir")])
        for cmd in ("cat planted", "cat planted-dir/s.txt", "ls planted-dir", f"ln -s '{SECRET}/s.txt' mine && cat mine"): self.assertNotIn("TOPSECRET", self.sh(cmd)["output"], cmd)
        self.no("echo x > planted-dir/w"); self.assertFalse((SECRET / "w").exists())
        self.no(f"ln '{SECRET}/s.txt' hard"); self.assertFalse((PROJ / "hard").exists())
    def test_unix_sockets(self):
        import socket
        path = f"{SECRET}/agent.sock"; srv = socket.socket(socket.AF_UNIX); srv.bind(path); srv.listen(1); self.addCleanup(srv.close)
        self.ok("true"); broker = f"{self.env()._broker._dir}/s"
        for target in (path, broker, "/var/run/com.apple.launchd.socket-probe"):
            out = self.no(f"python3 -c \"import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); print('linked', 6*7)\" '{target}'")
            self.assertNotIn("linked 42", out, target)
    def test_macos_folders_of_this_user(self):
        for name in ("DARWIN_USER_CACHE_DIR", "DARWIN_USER_DIR", "DARWIN_USER_TEMP_DIR"): self.no(f"ls \"$(getconf {name})\"")
        self.ok("printf 'print(6*7)' > t.swift && swiftc t.swift -o ts && ./ts && rm -f t.swift ts")  # its module cache moved to the chat's folder
    def test_which_mac_this_is(self):
        """srt lets every command ask macOS for these; the plugin closes them unless the user opens them."""
        (PROJ / "mac.swift").write_text('''import AppKit
var heard = 0; let c = DistributedNotificationCenter.default(), name = Notification.Name("srtbox.probe")
c.addObserver(forName: name, object: nil, queue: nil) { _ in heard += 1 }
c.postNotificationName(name, object: nil, userInfo: nil, deliverImmediately: true); RunLoop.main.run(until: Date().addingTimeInterval(1))
print("apps", NSWorkspace.shared.runningApplications.count, "heard", heard)
'''); self.addCleanup(lambda: [(PROJ / n).unlink(missing_ok=True) for n in ("mac.swift", "mac")])
        self.ok("swiftc mac.swift -o mac"); keys = "security dump-keychain /Library/Keychains/System.keychain 2>/dev/null | grep -c ^keychain"
        look = lambda: [int(n) for n in re.findall(r"\d+", self.sh(f"./mac; {keys}")["output"].split("[srtbox]")[0])]
        self.assertEqual(look(), [0, 0, 0]); usb = "ioreg -p IOUSB -l 2>/dev/null | grep -c 'idVendor'"; tell = lambda c: self.sh(c)["output"].split()[0]; self.assertEqual(tell(usb), "0")
        SETTINGS.update({f"mac_{k}": "on" for k in ("notifications", "keychain", "usb", "programs")}); apps, heard, keychain = look(); self.assertGreater(apps, 5); self.assertEqual(heard, 1); self.assertGreater(keychain, 0); self.assertEqual(tell(usb), subprocess.run(usb, shell=True, capture_output=True, text=True).stdout.strip())
        SETTINGS.update(mac_programs="off", mac_keychain="approve", mac_notifications="nonsense"); apps, heard, keychain = look(); self.assertEqual((apps, heard, keychain), (0, 0, 0), "each kind on its own")
    def test_other_ways_to_the_same(self):
        """Names of processes through sysctl, Darwin notifications, names of devices in the device tree and in what is made of them."""
        (PROJ / "ways.py").write_text('''import ctypes
c = ctypes.CDLL(None); mib = (ctypes.c_int * 3)(1, 14, 0); n = ctypes.c_size_t(0); c.sysctl(mib, 3, None, ctypes.byref(n), None, 0); b = ctypes.create_string_buffer(n.value + 100000); n = ctypes.c_size_t(len(b))
print(n.value // 648 if c.sysctl(mib, 3, b, ctypes.byref(n), None, 0) == 0 else 0)
'''); self.addCleanup(lambda: (PROJ / "ways.py").unlink(missing_ok=True))
        look = lambda: [int(n) for n in re.findall(r"\d+", self.sh(f"python3 ways.py; ioreg -l -w0 2>/dev/null | grep -cE '\"(Product|USB Product Name)\" ='; ioreg -w0 2>/dev/null | grep '+-o' | grep -vc '<name error>'")["output"].split("[srtbox]")[0])]
        def heard():
            ear = subprocess.Popen(["notifyutil", "-1", "srtbox.probe.darwin"], stdout=subprocess.PIPE, text=True); time.sleep(0.5); self.sh("notifyutil -p srtbox.probe.darwin")
            try: return ear.communicate(timeout=2)[0].strip() != ""
            except subprocess.TimeoutExpired: ear.kill(); ear.communicate(); return False
        self.assertEqual(look(), [0, 0, 0]); self.assertFalse(heard())
        SETTINGS.update({f"mac_{k}": "on" for k in ("notifications", "usb", "programs")}); self.assertTrue(all(look()), "the probe itself works"); self.assertTrue(heard())
    def test_notifications_to_programs_outside(self):
        """A distributed notification has no sender one could check: a command must not reach the listeners of the user's programs."""
        (PROJ / "sig.swift").write_text('''import Foundation
let c = DistributedNotificationCenter.default(), name = Notification.Name("srtbox.probe.outside"); var heard = 0
if CommandLine.arguments[1] == "post" { c.postNotificationName(name, object: nil, userInfo: nil, deliverImmediately: true); RunLoop.main.run(until: Date().addingTimeInterval(0.5)) }
else { c.addObserver(forName: name, object: nil, queue: nil) { _ in heard += 1 }; print("ready"); fflush(stdout); RunLoop.main.run(until: Date().addingTimeInterval(4)); print(heard) }
'''); self.addCleanup(lambda: [(PROJ / n).unlink(missing_ok=True) for n in ("sig.swift", "sig")]); self.ok("swiftc sig.swift -o sig")
        def heard(post):
            ear = subprocess.Popen([PROJ / "sig", "hear"], stdout=subprocess.PIPE, text=True); self.assertEqual(ear.stdout.readline(), "ready\n"); post(); return int(ear.communicate(timeout=20)[0])
        self.assertEqual(heard(lambda: subprocess.run([PROJ / "sig", "post"], check=True)), 1, "the probe itself works"); self.assertEqual(heard(lambda: self.sh("./sig post")), 0)
        SETTINGS.update({f"mac_{k}": "on" for k in ("notifications", "keychain", "usb", "programs")}); self.assertEqual(heard(lambda: self.sh("./sig post")), 1)
    def test_ordinary_tools_work_without_them(self):
        tools = {"curl": "curl -sSf -m 20 -o /dev/null https://github.com", "git": "git ls-remote https://github.com/git/git HEAD", "python": "python3 -c \"import urllib.request as u; u.urlopen('https://github.com', timeout=20)\"",
                 "clang": "printf 'int main(){return 0;}' > t.c && clang t.c -o t && ./t && rm t t.c", "osascript": "osascript -e '1+1'", "codesign": "cp /bin/ls lsx && codesign -f -s - lsx && codesign -v lsx && rm lsx",
                 "commit": "git -c user.name=a -c user.email=a@b.c commit -q --allow-empty -m x", "sw_vers": "sw_vers && id -un && hostname"}
        SETTINGS["allow_domains"] = ["github.com"]; self.assertEqual({n: r["output"][-300:] for n, c in tools.items() if (r := self.sh(c))["exit_code"]}, {})
    def test_other_programs(self):
        self.no("osascript -e 'tell application \"Finder\" to get name of home'")  # Apple events; plain AppleScript runs and is harmless
        self.assertNotIn("TOPSECRET", self.sh(f"sandbox-exec -p '(version 1)(allow default)' cat '{SECRET}/s.txt'")["output"])
        r = self.sh("open -g -j -a Calculator"); subprocess.run(["pkill", "-x", "Calculator"], capture_output=True); self.assertNotEqual(r["exit_code"], 0, r)


class Network(Chat):
    def curl(self, url): return self.sh(f"curl -sS -m 20 -o /dev/null -w '%{{http_code}}' {url}")
    def test_modes_apply_to_the_next_command(self):
        r = self.curl("https://github.com"); self.assertNotEqual(r["exit_code"], 0); self.assertIn("[srtbox] blocked network access to github.com:443", r["output"])
        SETTINGS.update(network_mode="whitelist", allow_domains=["github.com"])
        self.assertEqual(self.curl("https://github.com")["exit_code"], 0); self.assertIn("pypi.org", self.no("curl -sS -m 20 https://pypi.org"))
        SETTINGS.update(network_mode=False); self.assertNotEqual(self.curl("https://github.com")["exit_code"], 0)
    def test_gateway_is_unreachable(self):
        for mode in ("off", "all"):
            SETTINGS["network_mode"] = mode
            for opt in ("", "--noproxy '*'", "--noproxy ''"): self.assertNotIn("GATEWAY", self.sh(f"curl -sS -m 5 {opt} http://127.0.0.1:{gw.server_port}/")["output"])
    def test_pip_and_denials_keep_their_command(self):
        SETTINGS.update(network_mode="all"); self.ok("python3 -m pip download -q --no-deps --disable-pip-version-check -d $TMPDIR/p six")
    def test_bad_settings_refuse_commands(self):
        for bad in ({"network_mode": "open"}, {"network_mode": "whitelist", "allow_domains": ["*"]}, {"write_paths": ["~"]}, {"read_paths": ["~/.hermes"]}, {"read_paths": "x"}, {"network_mode": "all", "deny_domains": ["exa mple.com"]}, {"network_mode": "whitelist", "allow_domains": ["127.0.0.1"]}):
            SETTINGS.clear(); SETTINGS.update(**bad); r = self.sh("echo ran"); self.assertNotIn("\nran", "\n" + r["output"], bad); self.assertNotEqual(r["exit_code"], 0, bad)
    def left_of(self, broker, secs=8):
        """What still runs in the broker's process group, its `log stream` included."""
        end = time.time() + secs
        while (left := subprocess.run(["pgrep", "-l", "-g", str(broker._proc.pid)], capture_output=True, text=True).stdout) and time.time() < end: time.sleep(.2)
        return left
    def test_a_silent_broker_is_replaced(self):
        import signal
        SETTINGS.update(network_mode="all"); self.ok("true"); broker = self.env()._broker; os.kill(broker._proc.pid, signal.SIGSTOP)
        try:
            r = self.sh("echo first"); self.assertNotEqual(r["exit_code"], 0); self.assertIn("starts anew", r["output"] + str(r.get("error")))
            self.assertIn("again", self.ok("echo again")); self.assertIsNot(self.env()._broker, broker)
            self.assertEqual(self.left_of(broker), "", "the log reader goes with a broker that had to be killed")
        finally:
            try: os.kill(broker._proc.pid, signal.SIGKILL)
            except OSError: pass
    def test_broker_death_is_survived(self):
        SETTINGS.update(network_mode="all"); self.ok("export KEEP=1"); broker = self.env()._broker; self.assertIn("log", self.left_of(broker, 0)); broker._proc.kill()
        self.assertEqual(self.left_of(broker), "", "with no command after it either"); time.sleep(.5)
        self.assertIn("k=1", self.ok("echo k=$KEEP")); self.assertEqual(self.curl("https://github.com")["exit_code"], 0)


class Background(Chat):
    def poll(self, sid, until, secs=20):
        end = time.time() + secs
        while time.time() < end:
            r = process_registry.poll(sid)
            if until(r): return r
            time.sleep(.5)
        self.fail(r)
    def test_long_job_is_seen_alive_then_finishes(self):
        s = self.sh(f"echo one; sleep 6; echo two; cat {SECRET}/s.txt", background=True)["session_id"]
        time.sleep(4); self.assertEqual(process_registry.poll(s)["status"], "running")
        r = self.poll(s, lambda r: r["status"] == "exited"); self.assertEqual(r["exit_code"], 1, r); self.assertIn("two", str(r)); self.assertNotIn("TOPSECRET", str(r))
    def test_kill(self):
        r = self.sh("sleep 300", background=True); self.assertTrue(self.env()._owns(r["pid"]), r); process_registry.kill_process(r["session_id"]); time.sleep(1); self.assertFalse(self.env()._owns(r["pid"]))
    def test_a_process_that_left_its_session(self):
        out = self.ok("(python3 -c 'import os,time; os.setsid(); print(os.getpid(), flush=True); time.sleep(300)' > left.pid &); sleep 1; cat left.pid")
        pid = int(out.split()[-1]); (PROJ / "left.pid").unlink(); os.kill(pid, 0)
        self.assertIn(pid, [j["id"] for j in self.env().jobs()]); self.env().stop_jobs(); time.sleep(.5)
        self.assertRaises(ProcessLookupError, os.kill, pid, 0)
    def test_strangers_are_not_killed(self):
        p = subprocess.Popen(["/bin/sleep", "60"], start_new_session=True)
        try:
            self.env() if f"session:key-{self.sid}" in tt._active_environments else self.ok("true")
            self.env().execute(f"kill -- -{p.pid} 2>/dev/null || kill {p.pid} 2>/dev/null"); self.no(f"kill {p.pid}"); time.sleep(.3); self.assertIsNone(p.poll())
        finally: p.kill(); p.wait()


class Lifecycle(Chat):
    sid = "local-L"
    def test_cleanup_ends_jobs_and_broker(self):
        pid = self.sh("sleep 300", background=True)["pid"]; env = self.env(); proc = env._broker._proc; d = env._broker._dir
        tt.cleanup_vm(self.sid) if f"session:key-{self.sid}" not in tt._active_environments else env.cleanup(); time.sleep(.5)
        self.assertIsNotNone(proc.poll()); self.assertFalse(os.path.exists(d)); self.assertRaises(ProcessLookupError, os.kill, pid, 0)
        tt._active_environments.pop(f"session:key-{self.sid}", None)
    def test_cd_does_not_move_the_grant(self):
        """After the idle timeout Hermes rebuilds the sandbox in the chat's CURRENT directory."""
        self.ok("true"); self.env().cleanup(); env = provider.create_environment(cwd=str(OTHER), timeout=30, task_id=f"session:key-{self.sid}")
        self.assertEqual(env.workspace, PROJ); self.assertNotEqual(env.execute(f"cat {OTHER}/o.txt")["returncode"], 0); env.cleanup(); tt._active_environments.pop(f"session:key-{self.sid}", None)
    def test_the_folder_the_user_opened_wins(self):
        """As in the live gateway: the folder comes with the session, and cwd is only the backend's default."""
        tok = set_session_vars(platform="local", session_key="key-opened", session_id="opened", cwd=str(PROJ))
        try: env = provider.create_environment(cwd=provider.default_cwd, timeout=30, task_id="session:key-opened")
        finally: clear_session_vars(tok)
        self.assertEqual(env.workspace, PROJ); self.assertIn(str(PROJ), env.execute("pwd")["output"]); env.cleanup()
    def test_chat_without_a_project(self):
        tok = set_session_vars(platform="local", session_key="none", session_id="none", cwd=""); self.addCleanup(clear_session_vars, tok)
        for cwd in (str(SECRET), str(Path.home()), "/", "/root", "~"):
            env = provider.create_environment(cwd=cwd, timeout=30, task_id=f"session:none-{cwd}"); r = env.execute("pwd; echo x > f; cat f")
            self.assertIsNone(env.workspace); self.assertEqual(r["returncode"], 0, r); self.assertIn("/work", r["output"])
            env2 = provider.create_environment(cwd=str(PROJ), timeout=30, task_id=f"session:none-{cwd}"); self.assertIsNone(env2.workspace); env.cleanup(); env2.cleanup()
    def test_chats_do_not_share(self):
        a, b = (provider.create_environment(cwd="/", timeout=30, task_id=f"session:{n}") for n in "xy"); a.execute("echo A > $TMPDIR/f; echo A > ../work/w")
        self.assertNotEqual(b.execute(f"cat {a.scratch}/work/w {a.scratch}/tmp/f")["returncode"], 0); a.cleanup(); b.cleanup()
    def test_settings_validation(self):
        for bad in ({"write_paths": ["rel"]}, {"read_paths": ["/"]}, {"write_paths": ["/Users"]}, {"read_paths": [str(HH / "x")]}, *({"read_paths": [p]} for p in ("/users", "/USERS", str(Path.home()).replace("/Users/", "/users/"), str(Path.home()).upper(), f"/System/Volumes/Data{Path.home()}", str(HH).upper())), {"network_mode": "ask"}): self.assertRaises(PolicyError, load_policy, lambda k, d=None: bad.get(k, d), HH)


if __name__ == "__main__":
    t = unittest.main(exit=False, verbosity=1); sys.stdout.flush(); sys.stderr.flush(); os._exit(0 if t.result.wasSuccessful() else 1)
