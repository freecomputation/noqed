"""Exercise console navigation and rendering with no terminal or host probes."""
import curses
import os
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from security_guardian import console
from security_guardian.engine import Report
from security_guardian.model import Finding


ROWS = [
    Finding("access.root", "Access", "high", "Root login", "One login", "Review sessions"),
    Finding("net.binds", "Network", "review", "Listener", "Port 80", "Check ownership"),
    Finding("net.filter", "Network", "unknown", "Firewall", "Access denied", "Check policy"),
    Finding("kernel.test", "Kernel", "ok", "Kernel setting", "Value set", "Keep current"),
    Finding("net.note", "Network", "info", "Lease", "Expired", "Review the rules"),
]


class Screen:
    """In-memory curses surface that catches clipping errors and collisions."""

    def __init__(self, height, width):
        self.height, self.width = height, width
        self.refreshes = 0

    def getmaxyx(self):
        return self.height, self.width

    def erase(self):
        self.cells = [[" "] * self.width for _ in range(self.height)]

    def addnstr(self, y, x, text, n, style):
        if not (0 <= y < self.height and 0 <= x and 0 < n <= self.width - x):
            raise AssertionError(f"Out-of-bounds draw at {y}, {x} with width {n}")
        for offset, char in enumerate(text[:n], x):
            if not " " <= char <= "~":
                raise AssertionError("Nonprinting or double-width text reached curses")
            if self.cells[y][offset] != " ":
                raise AssertionError(f"Overlapping text on row {y} at {offset}: {text!r}")
            self.cells[y][offset] = char

    def refresh(self):
        self.refreshes += 1

    def text(self):
        return "\n".join("".join(row).rstrip() for row in self.cells)


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        for name, value in (("machine", "ThinkPad X200 / Trisquel"), ("power", "BAT 73%")):
            mock = patch.object(console, name, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)
        self.board = console.Board()

    def accept(self, rows=ROWS):
        self.board.accept(Report("2026-12-29T16:12:33+00:00", 11, "user", rows))

    def keys(self, *keys):
        for key in keys:
            self.board.key(ord(key) if isinstance(key, str) else key)

    def draw(self, height=24, width=80):
        screen = Screen(height, width)
        self.board.draw(screen, {}, "PAUSED" if self.board.paused else "SCANNING")
        self.assertEqual(screen.refreshes, 1)
        return screen.text()

    def test_first_sample_and_resize_prompt(self):
        first = self.draw()
        self.assertIn("security-guardian", first)
        self.assertIn("security-guardian", self.draw(11, 36))
        self.assertIn("Reading local evidence", first)
        self.keys(10, "j")
        self.assertEqual(self.board.page, "list")
        self.assertIsNone(self.board.current())
        self.assertIn("Resize", self.draw(10, 35))
        self.draw(1, 1)
        self.accept()
        self.assertIn("Root login", self.draw(11, 36))

    def test_small_and_wide_screens_keep_selection_visible(self):
        self.accept()
        self.keys("j")
        self.assertIn("Listener", self.draw(11, 36))
        medium = self.draw()
        self.assertIn("EVIDENCE", medium)
        self.assertIn("Port 80", medium)
        self.assertIn("Check ownership", medium)
        wide = self.draw(24, 120)
        for text in ("BAT 73%", "ThinkPad X200", "USER", "16:12:33Z", "NEXT STEP",
                     "Check ownership", "1 HIGH", "1 UNKNOWN", "1 INFO"):
            self.assertIn(text, wide)
        self.assertNotIn("BAT 73%", self.draw(24, 60))

    def test_group_cycle_shortcuts_and_empty_view(self):
        self.accept()
        self.keys(curses.KEY_BTAB)
        self.assertEqual(console.GROUPS[self.board.group], "Updates")
        self.assertIn("No findings", self.draw())
        self.keys(curses.KEY_DOWN, curses.KEY_ENTER)
        self.assertEqual((self.board.index, self.board.page), (0, "list"))
        self.keys(9, curses.KEY_RIGHT)
        self.assertEqual(console.GROUPS[self.board.group], "Network")
        self.assertEqual(self.board.rows(), [ROWS[1], ROWS[2], ROWS[4]])
        self.keys(curses.KEY_LEFT)
        self.assertEqual(self.board.rows(), ROWS)
        for i in range(1, len(console.GROUPS) + 1):
            self.keys(str(i))
            self.assertEqual(self.board.group, i - 1)

    def test_focus_intersects_group_and_resets_selection(self):
        self.accept()
        self.keys("j", "f")
        self.assertEqual(self.board.rows(), ROWS[:3])
        self.assertEqual(self.board.index, 0)
        self.assertIn("FOCUS 1/3", self.draw(11, 36))
        self.keys("2")
        self.assertEqual(self.board.rows(), ROWS[1:3])
        self.keys("5")
        self.assertIn("0/0", self.draw(11, 36))
        self.keys("f")
        self.assertEqual(self.board.current(), ROWS[3])

    def test_layout_breakpoints_keep_focused_row_and_position_in_bounds(self):
        self.accept([replace(ROWS[1], code=f"item.{n}") for n in range(30)])
        self.keys("f", *([curses.KEY_NPAGE] * 6))
        for width in (36, 43, 44, 55, 56, 75, 76, 82, 83, 93, 94, 103, 104):
            for height in (11, 16, 17, 24):
                with self.subTest(width=width, height=height):
                    frame = self.draw(height, width)
                    self.assertIn("FOCUS 30/30", frame)
                    self.assertIn("> REVIEW", frame)

    def test_page_keys_and_scroll_bounds_for_many_findings(self):
        rows = [replace(ROWS[0], code=f"row.{i}", title=f"Item {i:02}") for i in range(48)]
        self.accept(rows)
        self.keys(curses.KEY_UP, "k", curses.KEY_PPAGE)
        self.assertEqual(self.board.current(), rows[0])
        self.keys(curses.KEY_NPAGE)
        self.assertGreater(self.board.index, 1)
        self.keys(*([curses.KEY_NPAGE] * 10), "j")
        self.assertEqual(self.board.current(), rows[-1])
        compact = self.draw(11, 36)
        self.assertIn("Item 47", compact)
        self.assertNotIn("Item 00", compact)
        self.keys("k")
        self.assertEqual(self.board.current(), rows[-2])

    def test_detail_scroll_clamps_after_a_resize_and_refresh(self):
        long = replace(ROWS[0], evidence="Long evidence. " * 60)
        self.accept([long])
        self.keys(13)
        self.assertEqual(self.board.page, "detail")
        self.draw(11, 36)
        self.keys(*([curses.KEY_NPAGE] * 20))
        self.assertGreater(self.board.scroll, 0)
        self.assertEqual(self.board.scroll, self.board.limit)
        self.assertIn("Review sessions", self.draw(11, 36))
        self.keys("f", "2", curses.KEY_PPAGE)
        self.assertFalse(self.board.focus)
        self.assertEqual(self.board.group, 0)
        self.assertLess(self.board.scroll, self.board.limit)
        self.accept()
        self.assertIn("One login", self.draw(30, 110))
        self.assertEqual(self.board.scroll, 0)
        self.keys(27)
        self.assertEqual(self.board.page, "list")

    def test_refresh_keeps_open_finding_by_code_until_it_disappears(self):
        self.accept()
        self.keys(curses.KEY_DOWN, curses.KEY_ENTER)
        updated = replace(ROWS[1], evidence="Port 443")
        self.accept([updated, ROWS[0]])
        self.assertEqual(self.board.page, "detail")
        self.assertEqual(self.board.index, 0)
        self.assertIn("Port 443", self.draw())
        self.accept([ROWS[0]])
        self.assertEqual(self.board.page, "list")
        self.assertEqual(self.board.current(), ROWS[0])
        self.keys("f", 10)
        self.accept([replace(ROWS[0], level="ok")])
        self.assertIsNone(self.board.current())
        self.assertIn("No findings", self.draw())

    def test_change_log_is_bounded_and_scrollable(self):
        self.accept()
        self.keys("l")
        self.assertIn("No changes", self.draw())
        self.accept([replace(ROWS[0], level="review"), replace(ROWS[1], code="net.new")])
        log = self.draw()
        for event in ("changed", "observed", "no-longer-reported"):
            self.assertIn(event, log)
        for i in range(100):
            self.accept([replace(ROWS[0], title=f"Event {i}")])
        self.assertEqual(len(self.board.events), 80)
        self.assertIn("Event 99", self.draw(11, 80))
        self.keys(curses.KEY_NPAGE)
        self.assertNotIn("Event 99", self.draw(11, 80))
        self.keys("l")
        self.assertEqual((self.board.page, self.board.scroll), ("list", 0))

    def test_help_pause_refresh_quit(self):
        self.accept()
        self.keys("?")
        self.assertIn("LOCAL DEFENSE", self.draw())
        self.keys("?")
        self.assertEqual(self.board.page, "list")
        self.assertEqual(self.board.key(ord(" ")), "pause")
        self.assertIn("PAUSED", self.draw())
        self.assertEqual(self.board.key(ord("r")), "refresh")
        self.assertTrue(self.board.paused)
        self.keys(" ")
        self.assertFalse(self.board.paused)
        self.assertEqual(self.board.key(ord("q")), "quit")

    def test_pause_suppresses_automatic_checks_but_allows_manual_refresh(self):
        # Simulate two completed background reads and a long idle period.
        self.accept()
        screen = Mock()
        screen.getmaxyx.return_value = (24, 60)
        screen.getch.side_effect = [ord(" "), -1, ord("r"), -1, ord("q")]
        with patch.object(console, "ThreadPoolExecutor") as pool, \
                patch.object(console, "Monitor") as monitor, \
                patch("security_guardian.activity.Activity") as activity, \
                patch.object(console, "palette", return_value={}), \
                patch.object(curses, "curs_set"), patch.object(curses, "set_escdelay", create=True), \
                patch.object(console.time, "monotonic", side_effect=[0, 1, 500, 501, 502]):
            submit = pool.return_value.__enter__.return_value.submit
            activity.return_value.__enter__.return_value.ready.return_value = False
            submit.return_value.done.return_value = True
            submit.return_value.result.return_value = self.board.report
            console.run(screen, 10)
            self.assertEqual(submit.call_count, 2)
            submit.assert_called_with(monitor.return_value.collect)
            monitor.return_value.collect.assert_not_called()
        statuses = [args.args[2] for args in screen.addnstr.call_args_list
                    if args.args[2] in ("SCANNING", "PAUSED")]
        self.assertEqual(statuses, ["SCANNING", "PAUSED", "PAUSED", "SCANNING", "PAUSED"])

    def test_untrusted_text_is_sanitized_in_all_views(self):
        unusual = "red\x1b[2J\t\u202e\u2603\r"
        self.accept()
        self.accept([replace(ROWS[0], title=unusual, evidence=unusual, advice=unusual)])
        for key in (27, 10, "l"):
            self.keys(key)
            self.assertIn("red?", self.draw(24, 110))

    def test_no_color_needs_no_terminal_initialization(self):
        with patch.dict(os.environ, {"NO_COLOR": "1"}):
            with patch.object(curses, "has_colors", side_effect=AssertionError("terminal queried")):
                self.assertTrue(console.palette()["selected"] & curses.A_REVERSE)
