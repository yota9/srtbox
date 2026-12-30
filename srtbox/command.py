"""/sandbox: the user's way to see and change what a chat may do. Text is for the user, in Hermes' language (lang.py)."""
from __future__ import annotations

import shlex
import time
from pathlib import Path
from typing import Any, Callable

from . import audit
from .chats import SWITCH, Chats, cause, usable
from .lang import T
from .policy import MAC, Policy, PolicyError, clean_host

NET_ALIASES = {"off": "off", "all": "all", "black": "blacklist", "blacklist": "blacklist", "white": "whitelist",
               "whitelist": "whitelist", "manual": "manual"}
HELP_RU = """Команды /sandbox:
  status — что разрешено этому чату
  terminal on|approve|off|default — терминал и execute_code
  host on|approve|off|default — браузер, предпросмотр страниц, computer_use: они работают вне песочницы
  mcp <сервер> on|approve|off|default — MCP-сервер в этом чате
  search on|approve|off|default — поиск в интернете; approve — с вопросом перед каждым поиском; при выключенной сети закрыт, меняется вместе с режимом сети
  mac <вид> on|approve|off|default — сведения об этом Mac: programs, usb, notifications, keychain; approve — вопрос один раз на чат
  wait on|off — вопросы песочницы ждут ответа без ограничения или закрываются отказом через срок из настроек
  net off|all|black|white|manual|default — режим сети
  net allow|deny|rm <сайт> — списки сайтов; localhost:8080 — подключаться к порту на этом компьютере
  serve <порт> | serve rm <порт> — разрешить или запретить сервер чата на порту (только для этого компьютера)
  attach <путь> ro|rw — открыть папку или файл
  revoke <номер> — отозвать доступ к файлам
  refuse on|off — отказывать в доступе к закрытым файлам и папкам без вопроса
  trust — снять пометку «читал веб»
  quiet on|off — не спрашивать о командах терминала после чтения веба; пометка остаётся
  quiet mcp on|off — то же для MCP-серверов
  stop — завершить фоновые процессы чата"""
HELP_EN = """/sandbox commands:
  status — what this chat may do
  terminal on|approve|off|default — the terminal and execute_code
  host on|approve|off|default — browser, page previews, computer_use: they run outside the sandbox
  mcp <server> on|approve|off|default — an MCP server in this chat
  search on|approve|off|default — web search; approve: asks before each search; closed when the network is off, follows the network mode
  mac <kind> on|approve|off|default — information about this Mac: programs, usb, notifications, keychain; approve: asks once in a chat
  wait on|off — the sandbox's questions wait for an answer as long as it takes, or close as a refusal after the time in the settings
  net off|all|black|white|manual|default — network mode
  net allow|deny|rm <site> — site lists; localhost:8080 lets the chat connect to a port on this computer
  serve <port> | serve rm <port> — let the chat run a server on a port, or stop letting it (this computer only)
  attach <path> ro|rw — open a folder or file
  revoke <number> — take file access back
  refuse on|off — refuse closed files and folders without asking
  trust — remove the "read the web" mark
  quiet on|off — do not ask about terminal commands after web content; the mark stays
  quiet mcp on|off — the same for MCP servers
  stop — stop the chat's background processes"""


def _help() -> str:
    return T(HELP_RU, HELP_EN)


def _sw(value: str) -> str:
    return {"on": T("включён", "on"), "approve": T("с подтверждением", "asks for confirmation"), "off": T("выключен", "off")}[value]


def _net(mode: str) -> str:
    return {"off": T("выключена", "off"), "all": T("все сайты", "all sites"), "blacklist": T("все, кроме запрещённых", "all but blocked"),
            "whitelist": T("только разрешённые", "allowed sites only"),
            "manual": T("вручную: новый сайт закрыт, пока вы его не разрешите", "ask: a new site stays closed until you allow it")}[mode]


def _rw(mode_is_write: bool) -> str:
    return T("запись", "write") if mode_is_write else T("чтение", "read")


class SandboxCommand:
    def __init__(self, chats: Chats, base: Callable[[], Policy], active: Callable[[], bool], find_env: Callable[[str], Any], servers: Any,
                 hermes_ports: Callable[[], set[int]] = set, ask_seconds: Callable[[], int] = lambda: 60):
        self._chats, self._base, self._active, self._find_env, self._servers = chats, base, active, find_env, servers
        self._hermes_ports, self._ask_seconds = hermes_ports, ask_seconds

    def __call__(self, raw_args: str = "", *, session_id: str = "", **_: Any) -> str:
        try:
            # Windows-style backslashes do not occur here, but a path with an apostrophe does.
            try:
                parts = shlex.split(raw_args or "")
            except ValueError:
                parts = (raw_args or "").split()
            chat = self._chats.resolve(session_id)
            if not chat:
                return T("У этого чата ещё нет сессии. Отправьте любое сообщение и повторите.", "This chat has no session yet. Send any message and try again.")
            name, rest = (parts[0].lower(), parts[1:]) if parts else ("status", [])
            if name != "status":
                audit.record("command", chat, text=f"/sandbox {raw_args}"[:500])
            run = getattr(self, f"do_{name}", None) if name.isalpha() else None
            return run(chat, rest) if run else _help()
        except PolicyError as exc:
            return f"{T('Не выполнено', 'Not done')}: {exc}"

    def do_help(self, chat: str, rest: list[str]) -> str:
        return _help()

    def do_status(self, chat: str, rest: list[str]) -> str:
        data, policy = self._chats.get(chat), self._chats.effective(chat, self._base())
        lines = [] if self._active() else [T("⚠ Песочница НЕ включена: terminal.backend не srtbox. Права ниже не действуют.", "⚠ The sandbox is NOT on: terminal.backend is not srtbox. The rights below do not apply.")]
        lines.append(f"{T('Терминал', 'Terminal')}: {_sw(self._chats.terminal(chat))}")
        lines.append(f"{T('Вне песочницы (браузер, предпросмотр, computer_use)', 'Outside the sandbox (browser, previews, computer_use)')}: {_sw(self._chats.host(chat))}")
        lines += [f"{T('MCP-сервер', 'MCP server')} {s.name}: {self._mcp(chat, s)}" for s, _ in self._servers.all(chat)]
        lines.append(f"{T('Поиск в интернете', 'Web search')}: {_sw(self._chats.search(chat, policy.net['mode']))}")
        lines.append(self._mac_line(chat))
        lines.append(self._wait_line(chat))
        if data["taint"]:
            what = T("команды терминала идут без вопросов, остальное требует подтверждения", "terminal commands run without asking, the rest needs confirmation") if self._chats.quiet(chat) else T("команды требуют подтверждения", "commands need confirmation")
            why = cause(data["taint"])
            lines.append(f"⚠ {why[0].upper()}{why[1:]}, {_ago(data['taint']['at'])}: {what}. {T('Снять', 'To remove')}: /sandbox trust")
        elif self._chats.quiet(chat):
            lines.append(self._quiet_line(chat))
        if self._chats.quiet(chat, "quiet_mcp"):
            lines.append(self._quiet_mcp_line(chat))
        lines.append(f"{T('Сеть', 'Network')}: {_net(policy.net['mode'])}")
        for key, label in (("allow", T("разрешены", "allowed")), ("deny", T("запрещены", "blocked"))):
            if policy.net[key]:
                lines.append(f"  {label}: {', '.join(policy.net[key])}")
        for kind, label in (("allow", T("разрешены для всех чатов, в этом отключены", "allowed for all chats, off in this one")), ("deny", T("запрещены для всех чатов, в этом отключены", "blocked for all chats, off in this one"))):
            if off := [h for h in self._base().net[kind] if h in self._chats.sites_off(chat, kind)]:
                lines.append(f"  {label}: {', '.join(off)}")
        if data["serve"]:
            lines.append(f"{T('Серверы на портах', 'Servers on ports')}: " + ", ".join(
                f"{p}" + (f" ({T('до', 'until')} {time.strftime('%H:%M', time.localtime(data['serve_until'][str(p)]))})" if str(p) in data["serve_until"] else "")
                for p in data["serve"]))
        env = self._find_env(chat)
        if env is not None:
            lines.append(f"{T('Папка проекта', 'Project folder')} ({_rw(data['project'] != 'ro')}): {env.workspace or T('нет, своя папка ', 'none, a folder of its own ') + str(env.start_dir)}")
        else:
            lines.append(f"{T('Папка проекта', 'Project folder')} ({_rw(data['project'] != 'ro')}): {T('определится при первой команде', 'known at the first command')}")
        if self._chats.refuses_files(chat):
            lines.append(self._refuse_line(chat))
        own = {f["path"] for f in data["files"]}
        lines += [f"  {p} — {_rw(p in policy.write)} ({T('для всех чатов', 'for all chats')})" for p in (*policy.read, *policy.write) if str(p) not in own]
        lines += [f"  {p} — {T('общее правило, в этом чате отключено', 'a rule for all chats, off in this one')}" for p in data["off"] if p not in own]
        for f in data["files"]:
            gone = "" if usable(Path(f["path"])) else T(" — недоступен: путь исчез или изменился", " — unavailable: the path is gone or changed")
            lines.append(f"  [{f['id']}] {f['path']} — {_rw(f['mode'] == 'rw')}{gone}")
        return "\n".join(lines)

    def _switch(self, chat: str, key: str, rest: list[str], title: str) -> str:
        value = rest[0].lower() if len(rest) == 1 else ""
        if value not in (*SWITCH, "default"):
            return f"{T('Нужно', 'Usage')}: /sandbox {key} on|approve|off|default"
        self._chats.set_switch(chat, key, value)
        return f"{title}: {_sw(getattr(self._chats, key)(chat))}"

    def do_terminal(self, chat: str, rest: list[str]) -> str:
        return self._switch(chat, "terminal", rest, T("Терминал", "Terminal"))

    def do_host(self, chat: str, rest: list[str]) -> str:
        return self._switch(chat, "host", rest, T("Вне песочницы", "Outside the sandbox"))

    def do_mcp(self, chat: str, rest: list[str]) -> str:
        known = {s.name: s for s, _ in self._servers.all(chat)}
        value = rest[-1].lower() if len(rest) == 2 else ""
        if value not in (*SWITCH, "default"):
            return T(f"Нужно: /sandbox mcp <сервер> on|approve|off|default. Серверы: {', '.join(known) or 'нет'}", f"Usage: /sandbox mcp <server> on|approve|off|default. Servers: {', '.join(known) or 'none'}")
        if rest[0] not in known:
            return T(f"Сервера {rest[0]} нет. Есть: {', '.join(known) or 'ни одного'}", f"No server {rest[0]}. There are: {', '.join(known) or 'none'}")
        self._chats.set_mcp(chat, known[rest[0]], value)
        return f"{T('MCP-сервер', 'MCP server')} {rest[0]}: {self._mcp(chat, known[rest[0]])}"

    def _mcp(self, chat: str, server: Any) -> str:
        mode = self._chats.mcp(chat, server)
        return _sw(mode) + (T(", но спрашивает: в чате чужой текст", ", but asks: the chat holds text of others") if mode == "on" and self._chats.mcp_asks(chat, server) else "")

    def do_search(self, chat: str, rest: list[str]) -> str:
        value = rest[0].lower() if len(rest) == 1 else ""
        if value not in (*SWITCH, "default"):
            return f"{T('Нужно', 'Usage')}: /sandbox search on|approve|off|default"
        self._chats.set_switch(chat, "search", value)
        return f"{T('Поиск в интернете', 'Web search')}: {_sw(self._chats.search(chat, self._chats.effective(chat, self._base()).net['mode']))}"

    def do_mac(self, chat: str, rest: list[str]) -> str:
        kind, value = (rest[0].lower(), rest[1].lower()) if len(rest) == 2 else ("", "")
        if kind not in MAC or value not in (*SWITCH, "default"):
            return f"{T('Нужно', 'Usage')}: /sandbox mac {'|'.join(MAC)} on|approve|off|default"
        self._chats.set_mac(chat, kind, value)
        return self._mac_line(chat)

    def _mac_line(self, chat: str) -> str:
        return f"{T('Сведения о Mac', 'Information about this Mac')}: " + ", ".join(f"{k} {self._chats.mac(chat, k)}" for k in MAC)

    def do_quiet(self, chat: str, rest: list[str]) -> str:
        mcp = len(rest) == 2 and rest[0].lower() == "mcp"
        value = rest[-1].lower() if mcp or len(rest) == 1 else ""
        if value not in ("on", "off"):
            return f"{T('Нужно', 'Usage')}: /sandbox quiet [mcp] on|off"
        if mcp:
            self._chats.set_quiet(chat, value == "on", "quiet_mcp")
            return self._quiet_mcp_line(chat)
        self._chats.set_quiet(chat, value == "on")
        return self._quiet_line(chat)

    def _refuse_line(self, chat: str) -> str:
        if self._chats.refuses_files(chat):
            return T("Закрытые файлы и папки: отказ без вопроса", "Closed files and folders: refused without asking")
        return T("Закрытые файлы и папки: с вопросом", "Closed files and folders: asked about")

    def do_refuse(self, chat: str, rest: list[str]) -> str:
        value = rest[0].lower() if len(rest) == 1 else ""
        if value not in ("on", "off"):
            return f"{T('Нужно', 'Usage')}: /sandbox refuse on|off"
        self._chats.set_refuse_files(chat, value == "on")
        return self._refuse_line(chat)

    def _quiet_mcp_line(self, chat: str) -> str:
        if self._chats.quiet(chat, "quiet_mcp"):
            return T("После чтения веба: MCP-серверы без вопросов", "After web content: MCP servers are called without asking")
        return T("После чтения веба: вызовы MCP-серверов требуют подтверждения", "After web content: calls to MCP servers need confirmation")

    def _quiet_line(self, chat: str) -> str:
        if self._chats.quiet(chat):
            return T("После чтения веба: команды терминала без вопросов", "After web content: terminal commands run without asking")
        return T("После чтения веба: команды требуют подтверждения", "After web content: commands need confirmation")

    def _wait_line(self, chat: str) -> str:
        if self._chats.get(chat).get("patient"):
            return T("Вопросы песочницы: ждут ответа без ограничения", "Sandbox questions: wait for an answer as long as it takes")
        return T(f"Вопросы песочницы: без ответа отказ через {self._ask_seconds()} с", f"Sandbox questions: refused without an answer in {self._ask_seconds()} s")

    def do_wait(self, chat: str, rest: list[str]) -> str:
        value = rest[0].lower() if len(rest) == 1 else ""
        if value not in ("on", "off"):
            return f"{T('Нужно', 'Usage')}: /sandbox wait on|off"
        self._chats.set_patient(chat, value == "on")
        return self._wait_line(chat)

    def do_net(self, chat: str, rest: list[str]) -> str:
        verb = rest[0].lower() if rest else ""
        if verb in (*NET_ALIASES, "default") and len(rest) == 1:
            self._chats.set_net_mode(chat, NET_ALIASES.get(verb, "default"), self._base().net["mode"])
        elif verb in ("allow", "deny", "rm") and len(rest) == 2:
            host = clean_host(rest[1])
            if not self._chats.set_net_host(chat, verb, host) and verb == "rm":
                return T(f"{host} нет в списках этого чата", f"{host} is not on this chat's lists")
        else:
            return T("Нужно: /sandbox net off|all|black|white|manual|default или net allow|deny|rm <сайт>", "Usage: /sandbox net off|all|black|white|manual|default or net allow|deny|rm <site>")
        net = self._chats.effective(chat, self._base()).net
        text = f"{T('Сеть', 'Network')}: {_net(net['mode'])}"
        if verb == "allow" and net["mode"] == "off":
            text += T("\nСайт записан, но сеть выключена. Включите режим: /sandbox net white", "\nThe site is listed, but the network is off. Turn a mode on: /sandbox net white")
        elif verb == "deny" and net["mode"] == "all":
            text += T("\nВ режиме «все сайты» запреты не действуют. Включите: /sandbox net black", "\nIn \"all sites\" mode blocks do not apply. Turn on: /sandbox net black")
        elif verb == "allow" and host in net["deny"]:
            text += T("\nСайт запрещён в настройках плагина, и этот запрет важнее.", "\nThe site is blocked in the plugin settings, and that block wins.")
        return text + T("\nДействует со следующего соединения.", "\nTakes effect from the next connection.")

    def do_serve(self, chat: str, rest: list[str]) -> str:
        usage = T("Нужно: /sandbox serve <порт> или serve rm <порт>", "Usage: /sandbox serve <port> or serve rm <port>")
        verb, number = ("rm", rest[1]) if len(rest) == 2 and rest[0].lower() == "rm" else ("add", rest[0]) if len(rest) == 1 else ("", "")
        if not number.isdigit():
            return usage
        port = int(number)
        if verb == "add" and port in self._hermes_ports():
            return T(f"Порт {port} использует сам Hermes (например, модель): сервер чата там не разрешается.",
                     f"Hermes itself uses port {port} (a model, say): a chat's server is never allowed there.")
        had = self._chats.set_serve(chat, verb, port)
        if verb == "rm":
            return T(f"Порт {port} закрыт для сервера; запущенный там сервер чата будет остановлен.", f"Port {port} is closed for a server; the chat's server there will be stopped.") if had \
                else T(f"Порта {port} нет в списке этого чата", f"Port {port} is not on this chat's list")
        text = T(f"Чат может запустить сервер на порту {port}. К нему смогут подключаться только программы этого компьютера: сервер, доступный из сети, будет остановлен.",
                 f"The chat may run a server on port {port}. Only programs on this computer may connect to it: a server the network can reach is stopped.")
        if self._chats.effective(chat, self._base()).net["mode"] == "off":
            text += T("\nНо сеть чата выключена, и порт не действует. Включите режим: /sandbox net white", "\nBut the chat's network is off, and the port does not apply. Turn a mode on: /sandbox net white")
        return text

    def do_attach(self, chat: str, rest: list[str]) -> str:
        if len(rest) < 2 or rest[-1].lower() not in ("ro", "rw"):
            return T("Нужно: /sandbox attach <путь> ro|rw", "Usage: /sandbox attach <path> ro|rw")
        grant = self._chats.attach(chat, " ".join(rest[:-1]), rest[-1].lower(), self._base().hidden,
                                   project=getattr(self._find_env(chat), "workspace", None))
        return f"{'[%d]' % grant['id'] if grant['id'] else T('Папка проекта', 'Project folder')} {grant['path']} — {_rw(grant['mode'] == 'rw')}. {T('Действует со следующей команды.', 'Takes effect from the next command.')}"

    def do_revoke(self, chat: str, rest: list[str]) -> str:
        if len(rest) != 1 or not rest[0].strip("[]").isdigit():
            return T("Нужно: /sandbox revoke <номер из status>", "Usage: /sandbox revoke <number from status>")
        gone = self._chats.revoke(chat, int(rest[0].strip("[]")))
        if gone is None:
            return T("Такого номера нет", "No such number")
        return T(f"Отозвано: {gone['path']}. У уже запущенных процессов доступ остаётся; завершить их: /sandbox stop",
                 f"Revoked: {gone['path']}. Processes already running keep their access; to stop them: /sandbox stop")

    def do_trust(self, chat: str, rest: list[str]) -> str:
        self._chats.trust(chat)
        return T("Пометка снята. Она появится снова, когда чат прочитает веб-страницу.", "The mark is removed. It comes back when the chat reads a web page.")

    def do_stop(self, chat: str, rest: list[str]) -> str:
        env = self._find_env(chat)
        return f"{T('Завершено процессов', 'Processes stopped')}: {env._provider.stop_jobs(chat)}" if env is not None else T("В этом чате ещё ничего не запускалось", "Nothing has run in this chat yet")


def _ago(at: int) -> str:
    minutes = max(0, int(time.time() - at) // 60)
    return T("только что", "just now") if minutes < 1 else T(f"{minutes} мин назад", f"{minutes} min ago") if minutes < 120 else T(f"{minutes // 60} ч назад", f"{minutes // 60} h ago")
