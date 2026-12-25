"""A small Chrome DevTools Protocol client for driving the real UI in a real browser.

It starts `google-chrome --headless=new` with a throw-away profile, talks to one page over a websocket and
records what a person would see go wrong: uncaught exceptions, `console.error` calls, failed or refused
requests, and every URL the page asked for. Nothing here is specific to PathTrace.

    async with Browser() as browser:
        page = await browser.new_page(1360, 900)
        await page.goto("http://127.0.0.1:8501/")
        await page.wait_for("document.querySelector('h1')")
        print(await page.eval("document.title"), page.console_errors)

`websockets` is imported inside `Browser.start`, so importing this module never needs it.
Downloads never reach the person's own folders. A page that offers an export (a CSV, a zip) saves it into
the browser's throw-away folder, which is deleted with the profile, and Chrome is started with a throw-away
HOME as well. The checks read an export's text from the page itself, so they never need the saved file.
"""

import asyncio
import base64
import json
import os
import shutil
import socket
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

CHROME_NAMES = ("/usr/bin/google-chrome", "google-chrome", "chromium", "chromium-browser")


def find_chrome() -> str | None:
    for name in CHROME_NAMES:
        found = name if Path(name).is_file() else shutil.which(name)
        if found:
            return found
    return None


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class CdpError(RuntimeError):
    """The browser refused a command or the page threw while evaluating one."""


class Page:
    """One tab. Commands return when Chrome answers; events are collected on the lists below."""

    def __init__(self, socket_: Any) -> None:
        self._socket = socket_
        self._counter = 0
        self._waiting: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._reader: asyncio.Task[None] | None = None
        self.exceptions: list[str] = []
        self.console_errors: list[str] = []
        self.log_errors: list[str] = []
        self.requests: list[str] = []
        self.failed: list[str] = []
        self.bad_status: list[str] = []
        self._request_urls: dict[str, str] = {}

    # ----- plumbing -----

    async def start(self) -> None:
        self._reader = asyncio.create_task(self._read())
        for domain in ("Runtime", "Page", "Network", "Log", "DOM"):
            await self.call(f"{domain}.enable")

    async def stop(self) -> None:
        if self._reader:
            self._reader.cancel()
            try:
                await self._reader
            except (asyncio.CancelledError, Exception):  # noqa: BLE001, S110 - shutting down
                pass

    async def _read(self) -> None:
        async for raw in self._socket:
            message = json.loads(raw)
            if "id" in message:
                future = self._waiting.pop(message["id"], None)
                if future and not future.done():
                    future.set_result(message)
            else:
                self._on_event(message.get("method", ""), message.get("params", {}))

    def _on_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails", {})
            exception = details.get("exception", {})
            self.exceptions.append(str(exception.get("description") or details.get("text") or details))
        elif method == "Runtime.consoleAPICalled" and params.get("type") in ("error", "assert"):
            self.console_errors.append(
                " ".join(str(a.get("value", a.get("description", ""))) for a in params.get("args", []))
            )
        elif method == "Log.entryAdded" and params.get("entry", {}).get("level") == "error":
            entry = params["entry"]
            self.log_errors.append(
                f"{entry.get('source', '')}: {entry.get('text', '')} {entry.get('url', '')}".strip()
            )
        elif method == "Network.requestWillBeSent":
            url = params["request"]["url"]
            self.requests.append(url)
            self._request_urls[params["requestId"]] = url
        elif method == "Network.loadingFailed":
            url = self._request_urls.get(params.get("requestId", ""), "?")
            if not params.get("canceled"):
                self.failed.append(f"{url}: {params.get('errorText', '')}")
        elif method == "Network.responseReceived":
            response = params["response"]
            if response.get("status", 200) >= 400:
                self.bad_status.append(f"{response['status']} {response['url']}")

    async def call(
        self, method: str, params: dict[str, Any] | None = None, timeout: float = 30
    ) -> dict[str, Any]:
        self._counter += 1
        identifier = self._counter
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._waiting[identifier] = future
        await self._socket.send(json.dumps({"id": identifier, "method": method, "params": params or {}}))
        message = await asyncio.wait_for(future, timeout)
        if "error" in message:
            raise CdpError(f"{method}: {message['error'].get('message')}")
        result: dict[str, Any] = message.get("result", {})
        return result

    def problems(self) -> list[str]:
        """Everything the page did wrong since the last `clear()`."""
        return [
            *(f"exception: {text}" for text in self.exceptions),
            *(f"console.error: {text}" for text in self.console_errors),
            *(f"log error: {text}" for text in self.log_errors),
            *(f"request failed: {text}" for text in self.failed),
            *(f"bad status: {text}" for text in self.bad_status),
        ]

    def clear(self) -> None:
        for items in (
            self.exceptions,
            self.console_errors,
            self.log_errors,
            self.requests,
            self.failed,
            self.bad_status,
        ):
            items.clear()

    # ----- doing things -----

    async def eval(self, expression: str) -> Any:
        """Evaluate JavaScript in the page and return its JSON value (promises are awaited)."""
        result = await self.call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True, "userGesture": True},
        )
        if "exceptionDetails" in result:
            details = result["exceptionDetails"]
            raise CdpError(str(details.get("exception", {}).get("description") or details.get("text")))
        return result.get("result", {}).get("value")

    async def goto(
        self, url: str, ready: str = "document.readyState === 'complete'", timeout: float = 30
    ) -> None:
        await self.call("Page.navigate", {"url": url})
        await self.wait_for(ready, timeout)

    async def reload(self) -> None:
        await self.call("Page.reload", {"ignoreCache": True})
        await asyncio.sleep(0.2)
        await self.wait_for("document.readyState === 'complete'")

    async def wait_for(self, expression: str, timeout: float = 20, interval: float = 0.1) -> Any:
        deadline = asyncio.get_running_loop().time() + timeout
        last: Any = None
        while asyncio.get_running_loop().time() < deadline:
            try:
                last = await self.eval(expression)
            except CdpError:
                last = None
            if last:
                return last
            await asyncio.sleep(interval)
        raise TimeoutError(f"timed out after {timeout:.0f}s waiting for: {expression} (last value {last!r})")

    async def settle(self, quiet: float = 0.4) -> None:
        """Wait until the page has stopped changing for a moment (animations, late renders)."""
        await asyncio.sleep(quiet)

    async def center(self, selector: str, index: int = 0) -> tuple[float, float]:
        box = await self.eval(
            f"""(() => {{
              const el = document.querySelectorAll({json.dumps(selector)})[{index}];
              if (!el) return null;
              el.scrollIntoView({{block: 'center', inline: 'center'}});
              const r = el.getBoundingClientRect();
              return [r.left + r.width / 2, r.top + r.height / 2];
            }})()"""
        )
        if not box:
            raise CdpError(f"no element matches {selector!r} (index {index})")
        return float(box[0]), float(box[1])

    async def _mouse(self, kind: str, x: float, y: float, **extra: Any) -> None:
        await self.call("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, **extra})

    async def hover(self, selector: str, index: int = 0) -> None:
        x, y = await self.center(selector, index)
        await self._mouse("mouseMoved", x, y)
        await asyncio.sleep(0.15)

    async def click(self, selector: str, index: int = 0) -> None:
        x, y = await self.center(selector, index)
        await self._mouse("mouseMoved", x, y)
        await self._mouse("mousePressed", x, y, button="left", clickCount=1)
        await self._mouse("mouseReleased", x, y, button="left", clickCount=1)
        await asyncio.sleep(0.15)

    async def hover_at(self, x: float, y: float) -> None:
        await self._mouse("mouseMoved", x, y)
        await asyncio.sleep(0.15)

    async def click_at(self, x: float, y: float) -> None:
        await self._mouse("mouseMoved", x, y)
        await self._mouse("mousePressed", x, y, button="left", buttons=1, clickCount=1)
        await self._mouse("mouseReleased", x, y, button="left", buttons=0, clickCount=1)
        await asyncio.sleep(0.2)

    async def drag(self, x: float, y: float, dx: float, dy: float, steps: int = 6) -> None:
        """Press at (x, y), move by (dx, dy) in small steps and release: how a person pans a graph."""
        await self._mouse("mouseMoved", x, y)
        await self._mouse("mousePressed", x, y, button="left", buttons=1, clickCount=1)
        for i in range(1, steps + 1):
            await self._mouse("mouseMoved", x + dx * i / steps, y + dy * i / steps, button="left", buttons=1)
        await self._mouse("mouseReleased", x + dx, y + dy, button="left", buttons=0, clickCount=1)
        await asyncio.sleep(0.25)

    async def wheel(self, x: float, y: float, delta_y: float, ctrl: bool = False) -> None:
        """Scroll the wheel at (x, y); with `ctrl` the Control key is held down around it."""
        await self._mouse("mouseMoved", x, y)
        if ctrl:
            await self.call(
                "Input.dispatchKeyEvent",
                {"type": "rawKeyDown", "key": "Control", "code": "ControlLeft", "modifiers": 2},
            )
        await self.call(
            "Input.dispatchMouseEvent",
            {
                "type": "mouseWheel",
                "x": x,
                "y": y,
                "deltaX": 0,
                "deltaY": delta_y,
                "modifiers": 2 if ctrl else 0,
            },
        )
        await asyncio.sleep(0.3)
        if ctrl:
            await self.call(
                "Input.dispatchKeyEvent", {"type": "keyUp", "key": "Control", "code": "ControlLeft"}
            )

    async def type(self, selector: str, text: str, index: int = 0, clear: bool = True) -> None:
        """Focus an input and type as the user would (key events, so React's onChange runs)."""
        await self.eval(
            f"""(() => {{
              const el = document.querySelectorAll({json.dumps(selector)})[{index}];
              el.focus();
              if ({json.dumps(clear)}) el.select();
            }})()"""
        )
        if clear:
            await self.press("Backspace")
        if text:
            await self.call("Input.insertText", {"text": text})
        await asyncio.sleep(0.2)

    async def press(self, key: str) -> None:
        codes = {"Enter": 13, "Escape": 27, "Backspace": 8, "Tab": 9, "ArrowRight": 39, "ArrowLeft": 37}
        code = codes.get(key, 0)
        for kind in ("keyDown", "keyUp"):
            await self.call(
                "Input.dispatchKeyEvent",
                {
                    "type": kind,
                    "key": key,
                    "code": key,
                    "windowsVirtualKeyCode": code,
                    "nativeVirtualKeyCode": code,
                },
            )
        await asyncio.sleep(0.1)

    async def set_color_scheme(self, scheme: str) -> None:
        """Emulate the system's light or dark setting (what `prefers-color-scheme` reports)."""
        await self.call(
            "Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": scheme}]}
        )

    async def set_viewport(self, width: int, height: int) -> None:
        await self.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False},
        )

    async def screenshot(self, path: str | Path) -> Path:
        shot = await self.call("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False})
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(base64.b64decode(shot["data"]))
        return target


class Browser:
    """Headless Chrome with a temporary profile. Use as `async with Browser() as browser`."""

    def __init__(self, chrome: str | None = None) -> None:
        self.chrome = chrome or find_chrome()
        self.port = free_port()
        self._profile = tempfile.TemporaryDirectory(prefix="pathtrace-chrome-", ignore_cleanup_errors=True)
        # Chrome's download folder is a setting of the user's account, not of the profile: left alone, every
        # export click writes into ~/Downloads. So Chrome gets its own HOME, and downloads go inside it.
        self.home = Path(self._profile.name) / "home"
        self.downloads = self.home / "Downloads"
        self._process: subprocess.Popen[bytes] | None = None
        self._sockets: list[Any] = []
        self._pages: list[Page] = []

    async def __aenter__(self) -> "Browser":
        if not self.chrome:
            raise CdpError("Chrome is not installed (looked for google-chrome and chromium)")
        import websockets  # noqa: F401 - fail early with a clear message when the package is missing

        self.downloads.mkdir(parents=True, exist_ok=True)
        environment = {
            **os.environ,
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_CACHE_HOME": str(self.home / ".cache"),
            "XDG_DATA_HOME": str(self.home / ".local" / "share"),
            "XDG_DOWNLOAD_DIR": str(self.downloads),
        }
        self._process = subprocess.Popen(  # noqa: S603 - fixed arguments, our own temp profile
            [
                self.chrome,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-extensions",
                "--disable-background-networking",
                "--no-first-run",
                "--no-default-browser-check",
                f"--remote-debugging-port={self.port}",
                f"--user-data-dir={self._profile.name}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=environment,
        )
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json/version", timeout=2) as reply:  # noqa: S310
                    version = json.load(reply)
                break
            except Exception:  # noqa: BLE001 - Chrome is still starting
                await asyncio.sleep(0.2)
        else:
            raise CdpError("Chrome did not start")
        await self._send_downloads_to_the_temporary_folder(version["webSocketDebuggerUrl"])
        return self

    async def _send_downloads_to_the_temporary_folder(self, browser_socket_url: str) -> None:
        """Tell Chrome where downloads go; if it refuses, stop rather than risk the real folders."""
        import websockets

        async with websockets.connect(browser_socket_url, max_size=None) as socket_:
            await socket_.send(
                json.dumps(
                    {
                        "id": 1,
                        "method": "Browser.setDownloadBehavior",
                        "params": {"behavior": "allow", "downloadPath": str(self.downloads)},
                    }
                )
            )
            reply = json.loads(await asyncio.wait_for(socket_.recv(), timeout=10))
        if "error" in reply:
            raise CdpError(f"Chrome refused to move its downloads to a temporary folder: {reply['error']}")

    async def new_page(self, width: int = 1360, height: int = 900) -> Page:
        import websockets

        request = urllib.request.Request(  # noqa: S310
            f"http://127.0.0.1:{self.port}/json/new?about:blank", method="PUT"
        )
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            tab = json.load(response)
        socket_ = await websockets.connect(tab["webSocketDebuggerUrl"], max_size=None)
        self._sockets.append(socket_)
        page = Page(socket_)
        await page.start()
        await page.set_viewport(width, height)
        self._pages.append(page)
        return page

    async def __aexit__(self, *exc: object) -> None:
        for page in self._pages:
            await page.stop()
        for socket_ in self._sockets:
            try:
                await socket_.close()
            except Exception:  # noqa: BLE001, S110 - already closed
                pass
        if self._process:
            self._process.terminate()
            try:
                self._process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._process.kill()
        self._profile.cleanup()
