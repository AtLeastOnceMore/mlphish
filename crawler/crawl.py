"""
crawl.py — безопасный сбор текста страниц для обучения текстовой модели.

ЗАПУСКАТЬ ТОЛЬКО В ИЗОЛИРОВАННОЙ СРЕДЕ (одноразовый контейнер/ВМ, см. README.md).

Что делает:  GET-загрузка страницы в headless Chromium → извлечение тех же полей, что и content.js
(title, meta, кнопки, подписи, placeholder пароля, видимый текст ≤ 5000) → строка JSONL.
Чего НЕ делает:  не кликает, не вводит данные, не отправляет формы, не скачивает файлы, не сохраняет
HTML и скриншоты, не использует cookies/профиль, не ходит в частные сети.

  python crawl.py --input ../training/data/urls_dataset.csv --out crawl.jsonl \
      --n-phish 3000 --n-legit 3000 --probe-login --concurrency 6
"""
import argparse
import asyncio
import csv
import json
import random
import time
import urllib.request
import urllib.robotparser
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urlunparse

from playwright.async_api import async_playwright

from safety import Guard

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/124.0.0.0 Safari/537.36")
BLOCK_TYPES = {"image", "media", "font"}  # не нужны для текста, экономят трафик
LOGIN_PATHS = ["/login", "/signin", "/account/login", "/users/sign_in", "/auth/login"]
MAX_TEXT = 20000

# ВАЖНО: зеркало extractPageText()/hasSensitiveField() из ../content.js. Менять синхронно.
EXTRACT_JS = r"""
() => {
  const SENSITIVE = ['input[type="password"]','input[autocomplete="cc-number"]','input[autocomplete="one-time-code"]',
    'input[autocomplete="current-password"]','input[autocomplete="new-password"]'].join(',');
  const pick = (sel, fn) => Array.from(document.querySelectorAll(sel)).map(fn).join(' ');
  const title = document.title || '';
  const metaTags = pick('meta[name="description"], meta[name="keywords"]', (m) => m.getAttribute('content') || '');
  const buttons = pick('button, input[type="submit"], input[type="button"]', (b) => b.innerText || b.value || '');
  const labels = pick('label', (l) => l.innerText || '');
  const placeholders = pick('input[type="password"]', (i) => i.placeholder || '');
  const bodyText = document.body ? document.body.innerText.slice(0, 5000) : '';
  return {
    text: [title, metaTags, buttons, labels, placeholders, bodyText].join(' '),
    has_sensitive_field: !!document.querySelector(SENSITIVE),
    final_url: location.href
  };
}
"""


class HostThrottle:
    def __init__(self, delay):
        self.delay, self.last, self.locks = delay, {}, defaultdict(asyncio.Lock)

    async def wait(self, host):
        async with self.locks[host]:
            dt = time.monotonic() - self.last.get(host, 0)
            if dt < self.delay:
                await asyncio.sleep(self.delay - dt)
            self.last[host] = time.monotonic()


class Robots:
    """robots.txt учитываем для ЛЕГИТИМНЫХ сайтов. Для фишинга не применяем: у злоумышленников нет
    легитимных ожиданий от краулера, а цель — защита пользователей."""
    def __init__(self, guard):
        self.guard, self.cache = guard, {}

    async def allowed(self, url):
        p = urlparse(url)
        origin = f"{p.scheme}://{p.netloc}"
        if origin not in self.cache:
            rp = urllib.robotparser.RobotFileParser()
            robots_url = origin + "/robots.txt"
            ok, _ = await self.guard.check(robots_url)
            body = ""
            if ok:
                def fetch():
                    req = urllib.request.Request(robots_url, headers={"User-Agent": UA})
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.read(500_000).decode("utf-8", "replace")
                try:
                    body = await asyncio.to_thread(fetch)
                except Exception:
                    body = ""  # нет robots.txt — разрешено
            rp.parse(body.splitlines())
            self.cache[origin] = rp
        return self.cache[origin].can_fetch("*", url)


async def fetch_one(browser, rec, a, guard, throttle):
    out = {"id": rec["id"], "url": rec["url"], "label": rec["label"], "fetched_at": datetime.now(timezone.utc).isoformat(),
           "ok": False, "status": None, "error": None, "text": "", "has_sensitive_field": False,
           "final_url": None, "redirects": 0, "blocked_requests": 0, "download_attempt": False}
    ok, why = await guard.check(rec["url"])
    if not ok:
        out["error"] = f"guard:{why}"
        return out
    await throttle.wait(urlparse(rec["url"]).hostname or "")

    ctx = await browser.new_context(accept_downloads=False, service_workers="block", ignore_https_errors=True,
                                    user_agent=a.ua, locale="en-US", viewport={"width": 1280, "height": 800},
                                    permissions=[], java_script_enabled=True)
    try:
        async def router(route):
            req = route.request
            if req.resource_type in BLOCK_TYPES:
                return await route.abort()
            ok2, _ = await guard.check(req.url)   # каждый запрос, включая редиректы и подресурсы
            if not ok2:
                out["blocked_requests"] += 1
                return await route.abort("blockedbyclient")
            await route.continue_()

        await ctx.route("**/*", router)
        page = await ctx.new_page()
        ctx.on("page", lambda p: asyncio.create_task(p.close()))      # всплывающие окна закрываем
        page.on("dialog", lambda d: asyncio.create_task(d.dismiss()))  # alert/confirm — отклоняем
        page.on("download", lambda d: out.__setitem__("download_attempt", True))
        try:
            resp = await page.goto(rec["url"], wait_until="domcontentloaded", timeout=a.timeout * 1000)
            out["status"] = resp.status if resp else None
            if resp:
                r, n = resp.request, 0
                while r.redirected_from:
                    r, n = r.redirected_from, n + 1
                out["redirects"] = n
            await page.wait_for_timeout(a.settle_ms)  # дать отработать JS-рендеру
            data = await page.evaluate(EXTRACT_JS)
            out.update(text=data["text"][:MAX_TEXT], has_sensitive_field=data["has_sensitive_field"],
                       final_url=data["final_url"], ok=True)
        except Exception as e:
            msg = str(e)
            if "Download" in msg:
                out["download_attempt"] = True
            out["error"] = msg.splitlines()[0][:200]
    finally:
        await ctx.close()
    return out


def with_path(url, path):
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, path, "", "", ""))


async def process(browser, rec, a, guard, throttle, robots, writer):
    if rec["label"] == 0 and not a.ignore_robots and not await robots.allowed(rec["url"]):
        await writer({"id": rec["id"], "url": rec["url"], "label": 0, "ok": False, "error": "robots-disallow"})
        return
    res = await asyncio.wait_for(fetch_one(browser, rec, a, guard, throttle), timeout=a.timeout + 25)
    await writer(res)
    # Легитимные страницы ВХОДА: расширение анализирует текст только на страницах с полем пароля/карты,
    # значит и «хорошие» обучающие примеры должны быть такими же.
    if rec["label"] == 0 and a.probe_login and not res["has_sensitive_field"]:
        for path in LOGIN_PATHS[: a.login_probes]:
            sub = {**rec, "id": f"{rec['id']}#login", "url": with_path(rec["url"], path)}
            if not await robots.allowed(sub["url"]):
                continue
            r2 = await asyncio.wait_for(fetch_one(browser, sub, a, guard, throttle), timeout=a.timeout + 25)
            await writer(r2)
            if r2["ok"] and r2["has_sensitive_field"] and (r2["status"] or 0) < 400:
                break


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, help="CSV с колонками id,url,label,timestamp")
    ap.add_argument("--out", default="crawl.jsonl")
    ap.add_argument("--n-phish", type=int, default=2000, help="берутся САМЫЕ СВЕЖИЕ (они чаще ещё живы)")
    ap.add_argument("--n-legit", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--concurrency", type=int, default=6)
    ap.add_argument("--per-host-delay", type=float, default=2.0)
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--settle-ms", type=int, default=1500)
    ap.add_argument("--probe-login", action="store_true")
    ap.add_argument("--login-probes", type=int, default=3)
    ap.add_argument("--ignore-robots", action="store_true")
    ap.add_argument("--ua", default=UA)
    ap.add_argument("--no-sandbox", action="store_true", help="только если контейнер не даёт sandbox Chromium")
    ap.add_argument("--allow-private", action="store_true", help="ТОЛЬКО для локальных тестов")
    ap.add_argument("--recycle-after", type=int, default=100, help="перезапуск браузера каждые N страниц")
    a = ap.parse_args()

    rows = list(csv.DictReader(open(a.input, encoding="utf-8")))
    for r in rows:
        r["label"] = int(r["label"])
    ph = sorted([r for r in rows if r["label"] == 1], key=lambda r: r.get("timestamp", ""), reverse=True)[: a.n_phish]
    lg = [r for r in rows if r["label"] == 0]
    random.Random(a.seed).shuffle(lg)
    todo = ph + lg[: a.n_legit]
    out_path = Path(a.out)
    done = set()
    if out_path.exists():
        done = {json.loads(l)["id"] for l in out_path.open(encoding="utf-8") if l.strip()}
    todo = [r for r in todo if r["id"] not in done]
    print(f"к обработке: {len(todo)} (уже готово: {len(done)})")

    guard, throttle, robots = Guard(a.allow_private), HostThrottle(a.per_host_delay), None
    robots = Robots(guard)
    wlock, fh = asyncio.Lock(), out_path.open("a", encoding="utf-8")
    counter = {"n": 0}

    async def writer(rec):
        async with wlock:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            counter["n"] += 1
            if counter["n"] % 50 == 0:
                print(f"  записано {counter['n']}")

    args = ["--disable-extensions", "--disable-background-networking", "--mute-audio"]
    if a.no_sandbox:
        args.append("--no-sandbox")
    queue = asyncio.Queue()
    for r in todo:
        queue.put_nowait(r)

    async with async_playwright() as pw:
        async def worker():
            browser, used = await pw.chromium.launch(args=args), 0
            try:
                while True:
                    try:
                        rec = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    try:
                        await process(browser, rec, a, guard, throttle, robots, writer)
                    except Exception as e:  # падение одной страницы не должно ронять сбор
                        await writer({"id": rec["id"], "url": rec["url"], "label": rec["label"], "ok": False,
                                      "error": f"worker:{type(e).__name__}"})
                    used += 1
                    if used >= a.recycle_after or not browser.is_connected():
                        await browser.close()
                        browser, used = await pw.chromium.launch(args=args), 0
            finally:
                await browser.close()

        await asyncio.gather(*[worker() for _ in range(a.concurrency)])
    fh.close()
    print("готово →", out_path)


if __name__ == "__main__":
    asyncio.run(main())
