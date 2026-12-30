"""Keyboard-driven terminal console. All controls inside this view are read-only."""
import curses
import os
import math
import textwrap
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from .engine import LEVELS, Monitor, changes, machine, power
from .output import safe

GROUPS = ("All", "Network", "Access", "Integrity", "Kernel", "System", "Storage", "Updates")
HELP = """
security-guardian  /  LOCAL DEFENSE

Up / Down or k / j    Select a finding or scroll the open page
Enter                 Inspect evidence and suggested next steps
Tab / Shift-Tab       Cycle through groups
1 to 8                Jump directly to a group
f                     Toggle attention only (high, review, unknown)
l                     Recent changes from this session
r                     Refresh now, even while paused
Space                 Pause or resume automatic checks
?                     Show or close this guide
Esc                   Return to list
q                     Quit

HIGH calls for prompt investigation. REVIEW needs context. UNKNOWN means a check could not establish the result. OK only covers the observation described. INFO is context.

The console never applies changes. On a known-good host, use ./security-guardian init to create the baseline for this user. Use ./security-guardian apps, ./security-guardian devices check and ./security-guardian persistence check to inspect individual layers. Preview ./security-guardian usb-guard or ./security-guardian shield from a local shell. For more visibility, run an audited, administrator-owned copy as root.
""".strip()


def palette():
    plain = {"accent": curses.A_BOLD, "brand": curses.A_REVERSE | curses.A_BOLD,
             "dim": curses.A_DIM, "selected": curses.A_REVERSE, "high": curses.A_BOLD}
    if "NO_COLOR" in os.environ or not curses.has_colors():
        return plain
    try:
        curses.start_color()
        curses.use_default_colors()
        rich = curses.COLORS >= 256
        colors = {
            "accent": (86, 6), "high": (203, 1), "review": (221, 3),
            "unknown": (147, 5), "ok": (78, 2), "info": (75, 4),
            "dim": (245, 7), "brand": (234, 0), "selected": (231, 7),
        }
        for i, (name, pair) in enumerate(colors.items(), 1):
            bg = {"brand": (86, 6), "selected": (24, 4)}.get(name, (-1, -1))
            curses.init_pair(i, pair[0 if rich else 1], bg[0 if rich else 1])
            plain[name] = curses.color_pair(i)
        return plain
    except curses.error:
        return plain


def wrap(text, width):
    return [line for paragraph in safe_paragraphs(text)
            for line in textwrap.wrap(paragraph, max(1, width)) or [""]]


def safe_paragraphs(text):
    return [safe(s) for s in text.split("\n")]


def detail(row, width):
    return [("accent", row.title), ("dim", row.code), ("", ""), ("accent", "EVIDENCE"),
            *(("", line) for line in wrap(row.evidence, width)), ("", ""),
            ("accent", "NEXT STEP"), *(("", line) for line in wrap(row.advice, width))]


class Board:
    def __init__(self):
        self.page = "list"
        self.group = self.index = self.scroll = 0
        self.focus = self.paused = False
        self.report = None
        self.events = deque(maxlen=80)
        self.system = safe(machine())
        self.battery = ""
        self.limit = 0

    def accept(self, report):
        keep = self.current()
        if self.report:
            for event, row in changes(self.report, report):
                self.events.appendleft((row.level, f"{report.timestamp[11:19]}Z  "
                                       f"{event}  {row.title} / {row.level}  {row.evidence}"))
        self.report, self.battery = report, power()
        rows = self.rows()
        self.index = next((i for i, r in enumerate(rows) if keep and r.code == keep.code), 0)
        if self.page == "detail" and (not rows or rows[self.index].code != keep.code):
            self.page, self.scroll = "list", 0

    def rows(self):
        if not self.report:
            return []
        return [r for r in self.report.findings
                if (not self.group or r.group == GROUPS[self.group])
                and (not self.focus or r.level not in ("info", "ok"))]

    def current(self):
        rows = self.rows()
        return rows[self.index] if self.index < len(rows) else None

    def key(self, key):
        if key == ord("q"):
            return "quit"
        if key == ord("r"):
            return "refresh"
        if key == ord(" "):
            self.paused = not self.paused
            return "pause"
        if key in (ord("?"), ord("l"), 27, 10, 13, curses.KEY_ENTER):
            target = {ord("?"): "help", ord("l"): "log", 27: "list"}.get(key, "detail")
            if target == self.page or (target == "detail" and (not self.current() or self.page != "list")):
                target = "list"
            self.page, self.scroll = target, 0
            return
        delta = {curses.KEY_DOWN: 1, ord("j"): 1, curses.KEY_UP: -1, ord("k"): -1,
                 curses.KEY_NPAGE: 7, curses.KEY_PPAGE: -7}.get(key, 0)
        if self.page != "list":
            self.scroll = max(0, min(self.limit, self.scroll + delta))
            return
        if key in (9, curses.KEY_BTAB, curses.KEY_RIGHT, curses.KEY_LEFT):
            self.group = (self.group + (1 if key in (9, curses.KEY_RIGHT) else -1)) % len(GROUPS)
            self.index = 0
        elif ord("1") <= key <= ord("8"):
            self.group = key - ord("1")
            self.index = 0
        elif key == ord("f"):
            self.focus = not self.focus
            self.index = 0
        else:
            self.index = max(0, min(len(self.rows()) - 1, self.index + delta))

    def draw(self, screen, style, status):
        h, w = screen.getmaxyx()
        screen.erase()

        def put(y, x, text, kind="", width=None, bold=False):
            if not (0 <= y < h and 0 <= x < w - 1):
                return
            n = min(width if width is not None else w, w - x - 1)
            if n <= 0:
                return
            text = safe(text)
            if len(text) > n and n > 3:
                text = text[:n - 3] + "..."
            try:
                screen.addnstr(y, x, text, n, style.get(kind, 0) | (curses.A_BOLD if bold else 0))
            except curses.error:
                pass  # A SIGWINCH may arrive between getmaxyx and addnstr.

        if w < 36 or h < 11:
            put(0, 0, "security-guardian  /  q quit", "accent")
            put(2, 0, "Resize to 36 x 11 or larger")
            screen.refresh()
            return
        brand = "  security-guardian  "
        put(0, 1, brand, "brand", bold=True)
        right = "  ".join(s for s in (self.battery if w >= 76 else "", status) if s)
        left = len(brand) + 4
        put(0, left, self.system, "dim", w - left - 3 - len(right))
        put(0, w - len(right) - 2, right, "review" if self.paused else "accent")
        if not self.report:
            put(3, 2, "Reading local evidence ...", "accent")
            put(h - 1, 2, "q quit", "dim")
            screen.refresh()
            return
        counts = self.report.counts
        x = 2
        for level in LEVELS:
            label = level.upper() if w >= 56 else level[:1].upper()
            block = f"{counts[level]} {label}"
            put(2, x, block, level, bold=True)
            x += len(block) + (3 if w >= 66 else 2)
        scope = self.report.scope.upper()
        if w > x + 19:
            stamp = scope + "  " + self.report.timestamp[11:19] + "Z"
            if w > x + 33:
                stamp = f"{self.report.duration_ms} ms   " + stamp
            put(2, w - len(stamp) - 2, stamp, "dim")
        if self.page != "list":
            if self.page == "help":
                body = [("", line) for line in wrap(HELP, w - 6)]
            elif self.page == "log":
                body = [(level, line) for level, text in self.events for line in wrap(text, w - 6)]
                body = body or [("dim", "No changes since the first sample.")]
            else:
                body = detail(self.current(), w - 6)
            self.limit = max(0, len(body) - (h - 7))
            self.scroll = min(self.scroll, self.limit)
            put(4, 2, f" {self.page.upper()}  /  {self.scroll + 1} of {len(body)} lines ", "brand")
            for y, (level, text) in enumerate(body[self.scroll:self.scroll + h - 7], 5):
                put(y, 3, text, level)
            put(h - 1, 2, "Esc back   j/k scroll   q quit", "dim")
        else:
            x = 2
            if w >= (84 if self.focus else 78):
                for i, name in enumerate(GROUPS):
                    put(4, x, " " + name + " ", "brand" if i == self.group else "dim")
                    x += len(name) + 2
            else:
                put(4, 2, f" {self.group + 1} / {GROUPS[self.group]} ", "brand")
                put(4, 19, "Tab groups" if w >= 44 else "Tab", "dim")
            rows = self.rows()
            pos = f"{self.index + 1 if rows else 0}/{len(rows)}"
            if self.focus:
                pos = "FOCUS " + pos
            put(4, w - len(pos) - 2, pos, "accent")
            start = 6
            wide = w >= 104
            extra = 0 if wide or h < 17 else min(7, h // 4)
            slots = h - start - extra - 2
            edge = min(65, w // 2 + 4) if wide else w - 2
            offset = max(0, min(self.index - slots // 2, len(rows) - slots))
            if not rows:
                put(start, 2, "No findings in this view.", "dim")
            for i, row in enumerate(rows[offset:offset + slots], offset):
                y = start + i - offset
                selected = self.index == i
                put(y, 1, ">" if selected else " ", "accent", bold=True)
                put(y, 3, row.level.upper(), row.level, bold=selected)
                title = (f" {row.group:<10} " if edge >= 54 else " ") + row.title
                put(y, 11, title.ljust(edge - 11), "selected" if selected else "", edge - 11)
            if rows and (wide or extra):
                x, y = (edge + 3, start) if wide else (2, h - extra - 1)
                width = w - x - 3
                row = rows[self.index]
                if wide:
                    lines = detail(row, width)
                else:
                    lines = [("accent", "EVIDENCE  /  " + row.code),
                             *(("", line) for line in wrap(row.evidence, width))]
                    if len(lines) + 2 <= extra - 1:
                        lines.extend([("accent", "NEXT STEP"),
                                      *(("", line) for line in wrap(row.advice, width))])
                for line_no, (level, line) in enumerate(lines, y):
                    if line_no >= h - 2:
                        break
                    put(line_no, x, line, level, width)
            helpbar = ("j/k move   Enter details   f focus   r refresh   Space pause   l log   ? help   q quit"
                       if w >= 94 else "Tab group  Enter details  f focus  r refresh  l log  ? help  q quit"
                       if w >= 74 else "Enter details   ? help   q quit")
            put(h - 1, 2, helpbar, "dim")
        screen.refresh()


def run(screen, interval):
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    screen.keypad(True)
    if hasattr(curses, "set_escdelay"):
        curses.set_escdelay(40)
    from .activity import Activity
    board, styles = Board(), palette()
    due, task, earliest = 0, None, 0
    with Activity() as activity, ThreadPoolExecutor(max_workers=1) as workers:
        monitor = Monitor(activity)
        while True:
            now = time.monotonic()
            if task and task.done():
                board.accept(task.result())
                due, task, earliest = now + interval, None, now + 3
            if not task and not board.paused and now >= earliest and activity.ready(0):
                due = 0
            if not task and (due == 0 or (not board.paused and now >= due)):
                task = workers.submit(monitor.collect)
            status = "SCANNING" if task else ("PAUSED" if board.paused else f"LIVE  {math.ceil(due - now)}s")
            board.draw(screen, styles, status)
            screen.timeout(120 if task else (5000 if board.paused else 1000))
            action = board.key(screen.getch())
            if action == "quit":
                return
            if action == "refresh" and not task:
                due = 0
