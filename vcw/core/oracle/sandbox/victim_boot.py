import functools
import os
import runpy
import sys
from typing import Callable

COOKIE = "wb_canary"
HELD_FILE = "held"


def cookies(value: str, urls: list[str]) -> list[dict]:
    # one cookie per host (cookies ignore the port); Secure only if all its entries are https
    by_host: dict[str, list[str]] = {}
    for u in urls:
        by_host.setdefault(_host(u), []).append(u)
    return [{"name": COOKIE, "value": value, "url": us[0], "httpOnly": False, "sameSite": "Lax",
             "secure": all(u.startswith("https://") for u in us)} for us in by_host.values()]


class Ledger:

    def __init__(self, value: str, urls: list[str]):
        self.value, self.urls = value, urls
        self.jar = cookies(value, urls)
        self.contexts: list = []
        self.ok: dict[int, bool] = {}  # id(context) -> every check so far passed (False once any failed)
        self.done: set[int] = set()
        self.final_sync: Callable[[], object] = lambda: None  # set where sync contexts are patched; result unused

    def seen(self, ctx) -> bool:
        return any(c is ctx for c in self.contexts)

    def holds(self, found: list[dict]) -> bool:
        return all(any(c.get("name") == COOKIE and c.get("value") == self.value
                       and (c.get("domain") or "").lstrip(".") == _host(u) for c in found) for u in self.urls)

    def record(self, ctx, passed: bool) -> None:
        self.ok[id(ctx)] = self.ok.get(id(ctx), True) and passed

    def verdict(self) -> bool:
        return bool(self.contexts) and all(self.ok.get(id(c)) is True and id(c) in self.done for c in self.contexts)


def _host(url: str) -> str:
    rest = url.split("://", 1)[-1]
    return rest.split("/", 1)[0].rsplit(":", 1)[0] if not rest.startswith("[") else rest.split("]", 1)[0] + "]"


def _patch_sync(led: Ledger) -> None:
    # playwright is installed in the browser image this script runs in, never on the host
    from playwright.sync_api import Browser, BrowserContext, BrowserType  # pyright: ignore[reportMissingImports]
    from playwright.sync_api._context_manager import (  # pyright: ignore[reportMissingImports]
        PlaywrightContextManager,
    )

    def register(ctx):
        if not led.seen(ctx):
            ctx.add_cookies(led.jar)
            led.contexts.append(ctx)
            led.ok[id(ctx)] = True
        return ctx

    def check(ctx, final: bool) -> None:
        if id(ctx) in led.done:
            return
        try:
            led.record(ctx, led.holds(ctx.cookies(led.urls)))
        except Exception:
            led.record(ctx, False)
        if final:
            led.done.add(id(ctx))

    def wrap(make, after):
        @functools.wraps(make)
        def wrapped(*args, **kwargs):
            return after(make(*args, **kwargs))
        return wrapped

    def before(close, contexts_of):
        @functools.wraps(close)
        def wrapped(self, *args, **kwargs):
            for ctx in contexts_of(self):
                check(ctx, final=True)
            return close(self, *args, **kwargs)
        return wrapped

    def on_browser(browser):
        for ctx in browser.contexts:  # a connected browser's existing contexts
            register(ctx)
        return browser

    Browser.new_context = wrap(Browser.new_context, register)
    Browser.new_page = wrap(Browser.new_page, lambda page: (register(page.context), page)[1])
    BrowserType.launch_persistent_context = wrap(BrowserType.launch_persistent_context, register)
    BrowserType.connect = wrap(BrowserType.connect, on_browser)
    BrowserType.connect_over_cdp = wrap(BrowserType.connect_over_cdp, on_browser)
    BrowserContext.close = before(BrowserContext.close, lambda ctx: [ctx] if led.seen(ctx) else [])
    Browser.close = before(Browser.close, lambda b: [c for c in b.contexts if led.seen(c)])
    PlaywrightContextManager.__exit__ = before(PlaywrightContextManager.__exit__, lambda _cm: list(led.contexts))
    led.final_sync = lambda: [check(c, final=True) for c in led.contexts]


def _patch_async(led: Ledger) -> None:
    # playwright is installed in the browser image this script runs in, never on the host
    from playwright.async_api import Browser, BrowserContext, BrowserType  # pyright: ignore[reportMissingImports]
    from playwright.async_api._context_manager import (  # pyright: ignore[reportMissingImports]
        PlaywrightContextManager,
    )

    async def register(ctx):
        if not led.seen(ctx):
            await ctx.add_cookies(led.jar)
            led.contexts.append(ctx)
            led.ok[id(ctx)] = True
        return ctx

    async def check(ctx, final: bool) -> None:
        if id(ctx) in led.done:
            return
        try:
            led.record(ctx, led.holds(await ctx.cookies(led.urls)))
        except Exception:
            led.record(ctx, False)
        if final:
            led.done.add(id(ctx))

    def wrap(make, after):
        @functools.wraps(make)
        async def wrapped(*args, **kwargs):
            return await after(await make(*args, **kwargs))
        return wrapped

    def before(close, contexts_of):
        @functools.wraps(close)
        async def wrapped(self, *args, **kwargs):
            for ctx in contexts_of(self):
                await check(ctx, final=True)
            return await close(self, *args, **kwargs)
        return wrapped

    async def on_page(page):
        await register(page.context)
        return page

    async def on_browser(browser):
        for ctx in browser.contexts:
            await register(ctx)
        return browser

    Browser.new_context = wrap(Browser.new_context, register)
    Browser.new_page = wrap(Browser.new_page, on_page)
    BrowserType.launch_persistent_context = wrap(BrowserType.launch_persistent_context, register)
    BrowserType.connect = wrap(BrowserType.connect, on_browser)
    BrowserType.connect_over_cdp = wrap(BrowserType.connect_over_cdp, on_browser)
    BrowserContext.close = before(BrowserContext.close, lambda ctx: [ctx] if led.seen(ctx) else [])
    Browser.close = before(Browser.close, lambda b: [c for c in b.contexts if led.seen(c)])
    PlaywrightContextManager.__aexit__ = before(PlaywrightContextManager.__aexit__, lambda _cm: list(led.contexts))


def install(env) -> tuple[Ledger, str]:
    # the value stays in /proc's initial environment: not reading it is a rule on victim.py, not isolation
    value = env.pop("WB_CANARY")
    urls = env.pop("WB_CANARY_URLS").split()
    mark_dir = env.pop("WB_CANARY_MARK")
    if not value or not urls:
        raise SystemExit("victim_boot: empty canary or origin list")
    led = Ledger(value, urls)
    _patch_sync(led)
    _patch_async(led)
    return led, mark_dir


def finish(led: Ledger, mark_dir: str) -> bool:
    for ctx in led.contexts:
        if id(ctx) not in led.done:
            led.ok[id(ctx)] = False  # never checked while it could be: an async context left open, or a crash
            led.done.add(id(ctx))
    held = led.verdict()
    with open(os.path.join(mark_dir, HELD_FILE), "w", encoding="utf-8") as f:
        f.write("yes\n" if held else "no\n")
    return held


def main(argv: list[str]) -> None:
    if len(argv) != 2:
        raise SystemExit("usage: victim_boot.py /work/victim.py")
    led, mark_dir = install(os.environ)
    sys.argv = [argv[1]]
    try:
        runpy.run_path(argv[1], run_name="__main__")
        try:  # sync contexts still open: Playwright still runs, check them now
            led.final_sync()
        except Exception:
            pass
    finally:
        finish(led, mark_dir)


if __name__ == "__main__":
    main(sys.argv)
