"""Pure SVG chart figures: data in, CSP-safe HTML out.

Texts passed in (title, takeaway, labels, tips) are raw; each is escaped exactly once here.
Geometry uses presentation attributes and colour comes from class / data-tone, never style=.
This module knows nothing about the report domain and does not import i18n.
"""
import html
import re
import math
import unicodedata
from typing import List, Optional, Sequence, Tuple

WIDTH = 640
DESC_LIMIT = 5
LABEL_WIDTH = 28
DEFAULT_TONES = ("c0", "c1", "c2", "c3", "c4", "c5")
_STRINGS = {"show_data": "Show data", "more": "+{count} more"}

# bars layout
_LABEL_X = 170
_BAR_X = 178
_BAR_MAX = 402
_ROW_H = 24
_BAR_H = 14
# columns layout
_PLOT_X = 34
_PLOT_TOP = 12
_PLOT_H = 148
_COLUMNS_H = 196
_MAX_X_LABELS = 7
_LEGEND_COLS = 3
_LEGEND_ROW_H = 18
_LEGEND_MAX = 12
_STACK_H = 40


class Ids:
    """Hands out ids that are unique within one render."""

    def __init__(self, prefix: str = "c"):
        self._prefix = prefix
        self._count = 0

    def next(self) -> str:
        self._count += 1
        return "%s%d" % (self._prefix, self._count)


def _s(strings: Optional[dict], key: str) -> str:
    return (strings or {}).get(key) or _STRINGS[key]


_SPECIAL = re.compile(r'[&<>"\']')


def _esc(value) -> str:
    text = str(value)
    return html.escape(text, quote=True) if _SPECIAL.search(text) else text


def num(value: float) -> str:
    """One decimal place at most, without a trailing .0."""
    if not _is_drawable(value):
        return "—"
    text = "%.1f" % value
    return text[:-2] if text.endswith(".0") else text


def _is_drawable(value) -> bool:
    return isinstance(value, (int, float)) and math.isfinite(value) and value >= 0


def _valid(items: Sequence[dict]) -> List[dict]:
    return [i for i in items if _is_drawable(i.get("value"))]


def _has_mass(items: Sequence[dict]) -> bool:
    return sum(i["value"] for i in _valid(items)) > 0


def nice_ticks(maximum: float, count: int = 4) -> List[float]:
    """Ticks in 1/2/5 steps from 0; the last tick is >= maximum."""
    if not (isinstance(maximum, (int, float)) and math.isfinite(maximum)) or maximum <= 0:
        return [0, 1]
    raw = maximum / max(count, 1)
    exp = math.floor(math.log10(raw))
    frac = raw / (10 ** exp)
    nice = 1 if frac < 1.5 else 2 if frac < 3 else 5 if frac < 7 else 10
    step = nice * (10 ** exp)
    ticks, i = [], 0
    while True:
        tick = round(i * step, 10)
        ticks.append(tick)
        if tick >= maximum:
            return ticks
        i += 1


def _cell_width(ch: str) -> int:
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def fit_label(text: str, width: int) -> str:
    """Shorten by display width (CJK counts 2); add an ellipsis when cut."""
    if text_width(text) <= width:
        return text
    out, used = [], 0
    for ch in text:
        w = _cell_width(ch)
        if used + w > width - 1:
            break
        out.append(ch)
        used += w
    return "".join(out) + "…"


def text_width(text: str) -> int:
    """Display width in cells (CJK counts 2)."""
    return sum(_cell_width(c) for c in text)


def fit_path(text: str, width: int) -> str:
    """Shorten a file path from the front so the distinguishing tail stays: "…/pkg/file.py".

    When even the file name does not fit, the file name alone is cut from the end.
    """
    if text_width(text) <= width:
        return text
    parts = [part for part in text.split("/") if part] or [text]
    tail = parts[-1]
    if text_width("…/" + tail) > width:
        return fit_label(tail, width)
    for segment in reversed(parts[:-1]):
        candidate = segment + "/" + tail
        if text_width("…/" + candidate) > width:
            break
        tail = candidate
    return "…/" + tail


def with_unit(text: str, unit: str) -> str:
    """Join a number and its unit: "80%" without a space, "12 lines" with one."""
    if not unit:
        return text
    return text + unit if unit == "%" else text + " " + unit


def mark(shape: str, attrs: dict, item: dict) -> str:
    """One interactive data mark; shape is the SVG element name, attrs its geometry.

    A linked mark is one tab stop: the <a href> carries the tip, and the shape inside has no tabindex.
    """
    parts = ['class="mark"', 'data-tone="%s"' % _esc(item.get("tone") or "accent")]
    parts += ['%s="%s"' % (k, _esc(v)) for k, v in attrs.items()]
    text = _esc(item.get("tip") or "%s: %s" % (item.get("label", ""), num(item.get("value", 0))))
    tip = 'data-tip="%s" aria-label="%s"' % (text, text)
    href = item.get("href")
    linked = isinstance(href, str) and href.startswith("#")
    if not linked:
        parts += ['tabindex="0"', tip]
    if item.get("select"):
        parts += ['data-select-module="%s"' % _esc(item["select"]), 'role="button"']
    element = "<%s %s/>" % (shape, " ".join(parts))
    if linked:
        return '<a class="mark-link" href="%s" %s>%s</a>' % (_esc(href), tip, element)
    return element


def _desc(rows: Sequence[Tuple[str, str]], strings: Optional[dict]) -> str:
    shown = ["%s: %s" % r for r in rows[:DESC_LIMIT]]
    if len(rows) > DESC_LIMIT:
        shown.append(_s(strings, "more").format(count=len(rows) - DESC_LIMIT))
    return "; ".join(shown)


def figure(ids: Ids, kind: str, title: str, takeaway: str, svg_body: str, height: int, desc: str,
           table: Sequence[Tuple[str, str]], headers: Tuple[str, str], note: str = "",
           strings: Optional[dict] = None) -> str:
    uid = ids.next()
    t_id, d_id = uid + "-t", uid + "-d"
    rows = "".join("<tr><td>%s</td><td>%s</td></tr>" % (_esc(a), _esc(b)) for a, b in table)
    head = "<thead><tr><th>%s</th><th>%s</th></tr></thead>" % (_esc(headers[0]), _esc(headers[1]))
    return (
        '<figure class="chart" data-chart="%s">'
        '<figcaption class="chart-takeaway">%s</figcaption>'
        '<svg class="chart-svg" viewBox="0 0 %d %d" role="img" aria-labelledby="%s %s">'
        '<title id="%s">%s</title><desc id="%s">%s</desc>%s</svg>%s'
        '<details class="chart-data"><summary>%s</summary><table>%s<tbody>%s</tbody></table></details>'
        "</figure>"
    ) % (_esc(kind), _esc(takeaway or title), WIDTH, height, t_id, d_id,
         t_id, _esc(title), d_id, _esc(desc), svg_body,
         '<p class="chart-note">%s</p>' % _esc(note) if note else "",
         _esc(_s(strings, "show_data")), head, rows)


def _shown(item: dict, unit: str = "") -> str:
    """The value as text: the item's own "shown" text when given (e.g. "<0.1"), else num(), with the unit."""
    value = item.get("value")
    if not _is_drawable(value):
        return num(value)
    return with_unit(str(item.get("shown") or num(value)), unit)


def _table(items: Sequence[dict], unit: str = "") -> List[Tuple[str, str]]:
    return [(str(i.get("label", "")), _shown(i, unit)) for i in items]


def _text(x, y, text: str, cls: str = "chart-label", anchor: str = "") -> str:
    a = ' text-anchor="%s"' % anchor if anchor else ""
    return '<text class="%s" x="%s" y="%s"%s>%s</text>' % (cls, num(x), num(y), a, _esc(text))


def bars(ids: Ids, items: List[dict], *, title: str, takeaway: str, unit: str, limit: int = 12,
         percent: bool = False, labels: Tuple[str, str], strings: Optional[dict] = None,
         path_labels: bool = False) -> str:
    """Horizontal bars. path_labels cuts labels from the front (fit_path) so file paths stay distinct."""
    if not _has_mass(items):
        return ""
    drawn = _valid(items)[:limit]
    peak = max(i["value"] for i in drawn) or 1
    total = sum(i["value"] for i in _valid(items))
    body = []
    for n, item in enumerate(drawn):
        y = 4 + n * _ROW_H
        value = item["value"]
        width = round(value / peak * _BAR_MAX, 1)
        shown = ("%s%%" % num(value / total * 100)) if percent else _shown(item, unit)
        fit = fit_path if path_labels else fit_label
        body.append(_text(_LABEL_X, y + _BAR_H - 2, fit(str(item.get("label", "")), LABEL_WIDTH), anchor="end"))
        if width > 0:
            tipped = dict(item, tip=item.get("tip") or "%s: %s" % (item.get("label", ""), shown))
            body.append(mark("rect", {"x": _BAR_X, "y": y, "width": num(width), "height": _BAR_H,
                                      "data-origin": "left"}, tipped))
        body.append(_text(_BAR_X + width + 6, y + _BAR_H - 2, shown, "chart-value"))
    hidden = len(_valid(items)) - len(drawn)
    note = _s(strings, "more").format(count=hidden) if hidden > 0 else ""
    table = _table(items, unit)
    return figure(ids, "bars", title, takeaway, "".join(body), len(drawn) * _ROW_H + 8,
                  _desc(table, strings), table, labels, note, strings)


def stacked(ids: Ids, items: List[dict], *, title: str, takeaway: str, labels: Tuple[str, str],
            strings: Optional[dict] = None) -> str:
    if not _has_mass(items):
        return ""
    drawn = [i for i in _valid(items) if i["value"] > 0]
    total = sum(i["value"] for i in drawn)
    body, x = [], 0.0
    for n, item in enumerate(drawn):
        tone = item.get("tone") or DEFAULT_TONES[n % len(DEFAULT_TONES)]
        item = dict(item, tone=tone)
        edge = WIDTH if n == len(drawn) - 1 else round(x + item["value"] / total * WIDTH, 1)
        body.append(mark("rect", {"x": num(x), "y": 0, "width": num(edge - x), "height": _STACK_H,
                                  "data-origin": "left"}, item))
        drawn[n] = item
        x = edge
    col_w = WIDTH // _LEGEND_COLS
    for n, item in enumerate(drawn[:_LEGEND_MAX]):
        lx, ly = (n % _LEGEND_COLS) * col_w, _STACK_H + 14 + (n // _LEGEND_COLS) * _LEGEND_ROW_H
        body.append('<rect class="swatch" data-tone="%s" x="%d" y="%d" width="10" height="10"/>'
                    % (_esc(item["tone"]), lx, ly - 9))
        text = "%s %s%%" % (fit_label(str(item.get("label", "")), 20), num(item["value"] / total * 100))
        body.append(_text(lx + 14, ly, text))
    rows = (min(len(drawn), _LEGEND_MAX) + _LEGEND_COLS - 1) // _LEGEND_COLS
    table = _table(items)
    return figure(ids, "stacked", title, takeaway, "".join(body), _STACK_H + 14 + rows * _LEGEND_ROW_H,
                  _desc(table, strings), table, labels, strings=strings)


def columns(ids: Ids, items: List[dict], *, title: str, takeaway: str, labels: Tuple[str, str],
            note: str = "", strings: Optional[dict] = None) -> str:
    if not _has_mass(items):
        return ""
    peak = max(i["value"] for i in _valid(items))
    ticks = nice_ticks(peak)
    top = ticks[-1] or 1
    base = _PLOT_TOP + _PLOT_H
    body = []
    for tick in ticks:
        y = base - tick / top * _PLOT_H
        body.append('<line class="chart-grid" x1="%d" y1="%s" x2="%d" y2="%s"/>' % (_PLOT_X, num(y), WIDTH, num(y)))
        body.append(_text(_PLOT_X - 6, y + 4, num(tick), "chart-axis", "end"))
    slot = (WIDTH - _PLOT_X) / len(items)
    every = max(1, math.ceil(len(items) / _MAX_X_LABELS))
    for n, item in enumerate(items):
        cx = _PLOT_X + (n + 0.5) * slot
        if n % every == 0:
            body.append(_text(cx, base + 16, fit_label(str(item.get("label", "")), 8), "chart-axis", "middle"))
        value = item.get("value")
        if not _is_drawable(value) or value <= 0:
            continue
        h = round(value / top * _PLOT_H, 1)
        w = round(slot * 0.7, 1)
        body.append(mark("rect", {"x": num(cx - w / 2), "y": num(base - h), "width": num(w), "height": num(h),
                                  "data-origin": "bottom"}, item))
    table = _table(items)
    return figure(ids, "columns", title, takeaway, "".join(body), _COLUMNS_H, _desc(table, strings),
                  table, labels, note, strings)
