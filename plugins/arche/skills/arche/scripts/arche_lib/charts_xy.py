"""Two-dimensional SVG charts: squarified treemap and scatter plot.

Built on the shared figure/mark helpers in charts.py. Texts are raw; escaping happens there.
"""
import math
from typing import List, Optional, Sequence, Tuple

from .charts import (DEFAULT_TONES, WIDTH, Ids, _desc, _esc, _is_drawable, _text, figure, fit_label,
                     fit_path, mark, nice_ticks, num, text_width, with_unit)

Rect = Tuple[float, float, float, float]

# treemap layout
_TREE_H = 260
_MIN_LABEL_W = 48
_MIN_LABEL_H = 18
_CHAR_W = 7
_OTHER_TONE = "c5"
# scatter layout
_PX0, _PX1 = 48, WIDTH - 12
_PY0, _PY1 = 28, 232  # the band above _PY0 holds the y-axis title
_SCATTER_H = 276
_Y_TITLE = 12
_LOG_RATIO = 100
_MAX_LOG_TICKS = 6
_POINT_R = 4
_LABEL_CHARS = 22
_CONTEXT_R = 3
_LABEL_CELL_W = 6.2  # px per display cell at the 11px label font
_LABEL_GAP = 12  # labels closer than this vertically may collide
_FALLBACK_ROWS = 5  # table rows when no point is highlighted
_STRINGS = {"showing": "Showing {shown} of {total} points", "only_hot": "Only highlighted files are listed",
            "top_listed": "The {count} highest points are listed"}


def _worst(row: Sequence[float], side: float) -> float:
    total = sum(row)
    if total <= 0 or side <= 0:
        return math.inf
    return max(max(side * side * a / (total * total), total * total / (side * side * a)) for a in row)


def squarify(values: List[float], x: float, y: float, w: float, h: float) -> List[Rect]:
    """Squarified treemap (Bruls et al.). Values should be descending; output keeps input order."""
    total = sum(values)
    if not values or total <= 0 or w <= 0 or h <= 0:
        return [(x, y, 0.0, 0.0) for _ in values]
    areas = [v / total * w * h for v in values]
    rects: List[Rect] = []
    i = 0
    while i < len(areas):
        side = min(w, h)
        row = [areas[i]]
        j = i + 1
        while j < len(areas) and _worst(row + [areas[j]], side) <= _worst(row, side):
            row.append(areas[j])
            j += 1
        thickness = sum(row) / side if side > 0 else 0.0
        offset = 0.0
        for a in row:
            length = a / thickness if thickness > 0 else 0.0
            if w >= h:  # column on the left, filled top to bottom
                rects.append((x, y + offset, thickness, length))
            else:  # row on top, filled left to right
                rects.append((x + offset, y, length, thickness))
            offset += length
        if w >= h:
            x, w = x + thickness, w - thickness
        else:
            y, h = y + thickness, h - thickness
        i = j
    return rects


def _tip(label: str, value: float, unit: str) -> str:
    return "%s: %s" % (label, with_unit(num(value), unit))


def treemap(ids: Ids, items: List[dict], *, title: str, takeaway: str, unit: str, limit: int = 12,
            other_label: str, labels: Tuple[str, str], strings: Optional[dict] = None) -> str:
    cells = sorted((i for i in items if _is_drawable(i.get("value")) and i["value"] > 0),
                   key=lambda i: -i["value"])
    if not cells:
        return ""
    shown, rest = cells[:limit], cells[limit:]
    if rest:
        shown = shown + [{"label": other_label, "value": sum(i["value"] for i in rest), "tone": _OTHER_TONE}]
    rects = squarify([i["value"] for i in shown], 0, 0, WIDTH, _TREE_H)
    body, table = [], []
    for n, (item, (rx, ry, rw, rh)) in enumerate(zip(shown, rects)):
        label = str(item.get("label", ""))
        item = dict(item, tone=item.get("tone") or DEFAULT_TONES[n % len(DEFAULT_TONES)],
                    tip=item.get("tip") or _tip(label, item["value"], unit))
        body.append(mark("rect", {"x": num(rx), "y": num(ry), "width": num(rw), "height": num(rh)}, item))
        if rw >= _MIN_LABEL_W and rh >= _MIN_LABEL_H:
            body.append(_text(rx + 6, ry + 14, fit_label(label, max(int(rw // _CHAR_W) - 1, 2)), "cell-label"))
        table.append((label, _tip("", item["value"], unit)[2:]))
    return figure(ids, "treemap", title, takeaway, "".join(body), _TREE_H, _desc(table, strings), table,
                  labels, strings=strings)


# ---- scatter ----

def _log_axis(vals: Sequence[float]):
    pos = [v for v in vals if v > 0]
    if not pos or max(pos) / min(pos) <= _LOG_RATIO:
        return None
    lo = math.floor(math.log10(min(pos)))
    hi = max(math.ceil(math.log10(max(pos))), lo + 1)
    step = max(1, math.ceil((hi - lo) / _MAX_LOG_TICKS))
    ticks = [10.0 ** e for e in range(lo, hi + 1, step)]
    if math.log10(ticks[-1]) < hi:
        ticks.append(10.0 ** hi)
    return lo, hi, ticks


def _axis(vals: Sequence[float]):
    """Return (to_fraction, ticks) for one axis."""
    log = _log_axis(vals)
    if log:
        lo, hi, ticks = log
        span = float(hi - lo)
        return (lambda v: 0.0 if v <= 0 else min(max((math.log10(v) - lo) / span, 0.0), 1.0)), ticks
    low = min(0.0, min(vals))
    spread = max(vals) - low
    if spread <= 1e-9:
        return (lambda v: 0.0), [0, 1]
    ticks = [low + t for t in nice_ticks(spread)]
    span = ticks[-1] - low
    return (lambda v: (v - low) / span), ticks


def _finite(v) -> bool:
    return isinstance(v, (int, float)) and math.isfinite(v)


def _pick(points: List[dict], hot_of, max_points: int) -> List[dict]:
    if len(points) <= max_points:
        return points
    hot = [p for p in points if hot_of(p)]
    rest = sorted((p for p in points if not hot_of(p)), key=lambda p: str(p.get("label", "")))
    budget = max(max_points - len(hot), 0)
    kept = [rest[int(k * len(rest) / budget)] for k in range(budget)] if budget else []
    keep_ids = set(map(id, hot)) | set(map(id, kept))
    return [p for p in points if id(p) in keep_ids]


def _point_labels(labelled: List[dict], px, py) -> List[str]:
    """Path labels cut from the front; a label whose box would overlap one already placed is skipped."""
    placed: List[Tuple[float, float, float]] = []
    out: List[str] = []
    for p in labelled:
        text = fit_path(str(p.get("label", "")), _LABEL_CHARS)
        x, y = px(p["x"]), py(p["y"]) + 4
        left = x > (_PX0 + _PX1) / 2
        width = text_width(text) * _LABEL_CELL_W
        x0, x1 = (x - 8 - width, x - 8) if left else (x + 8, x + 8 + width)
        if any(abs(y - oy) < _LABEL_GAP and x0 < ox1 and ox0 < x1 for oy, ox0, ox1 in placed):
            continue
        placed.append((y, x0, x1))
        out.append(_text(x + (-8 if left else 8), y, text, "point-label", "end" if left else "start"))
    return out


def scatter(ids: Ids, points: List[dict], *, title: str, takeaway: str, x_label: str, y_label: str,
            hot: Optional[Tuple[float, float]], label_limit: int = 5, max_points: int = 600,
            labels: Tuple[str, str], strings: Optional[dict] = None) -> str:
    pts = [p for p in points if all(_finite(p.get(k)) for k in ("x", "y"))]
    if not pts:
        return ""

    def is_hot(p: dict) -> bool:
        return bool(hot) and p["x"] >= hot[0] and p["y"] >= hot[1]

    drawn = _pick(pts, is_hot, max_points)
    fx, xticks = _axis([p["x"] for p in drawn])
    fy, yticks = _axis([p["y"] for p in drawn])
    px = lambda v: _PX0 + fx(v) * (_PX1 - _PX0)  # noqa: E731
    py = lambda v: _PY1 - fy(v) * (_PY1 - _PY0)  # noqa: E731
    body: List[str] = []
    for t in xticks:
        body.append('<line class="chart-grid" x1="%s" y1="%d" x2="%s" y2="%d"/>' % (num(px(t)), _PY0, num(px(t)), _PY1))
        body.append(_text(px(t), _PY1 + 14, num(t), "chart-axis", "middle"))
    for t in yticks:
        body.append('<line class="chart-grid" x1="%d" y1="%s" x2="%d" y2="%s"/>' % (_PX0, num(py(t)), _PX1, num(py(t))))
        body.append(_text(_PX0 - 6, py(t) + 4, num(t), "chart-axis", "end"))
    if hot:
        hx, hy = px(hot[0]), py(hot[1])
        hx, hy = min(max(hx, _PX0), _PX1), min(max(hy, _PY0), _PY1)
        body.append('<rect class="chart-hot" x="%s" y="%s" width="%s" height="%s"/>'
                    % (num(hx), num(_PY0), num(_PX1 - hx), num(hy - _PY0)))
    body.append(_text(_PX1, _PY1 + 28, x_label, "chart-axis", "end"))
    body.append(_text(0, _Y_TITLE, y_label, "chart-axis"))
    labelled = sorted((p for p in drawn if is_hot(p)), key=lambda p: -p["y"])[:label_limit]
    labelled_ids = set(map(id, labelled))
    table: List[Tuple[str, str]] = []
    context_dots: List[str] = []
    live: List[str] = []
    for p in drawn:
        if not is_hot(p):
            context_dots.append('<circle class="mark" data-tone="accent" cx="%s" cy="%s" r="%d"/>'
                                % (num(px(p["x"])), num(py(p["y"])), _CONTEXT_R))
            continue
        label = str(p.get("label", ""))
        pair = "%s · %s" % (num(p["x"]), num(p["y"]))
        item = {"label": label, "tone": "warn", "href": p.get("href"),
                "tip": p.get("tip") or "%s: %s" % (label, pair)}
        live.append(mark("circle", {"cx": num(px(p["x"])), "cy": num(py(p["y"])), "r": _POINT_R}, item))
        table.append((label, pair))
    if context_dots:
        body.append('<g aria-hidden="true">%s</g>' % "".join(context_dots))
        if table:
            table.append(((strings or {}).get("only_hot") or _STRINGS["only_hot"], ""))
        else:  # nothing highlighted: list the points highest on the y axis so the table is not empty
            top = sorted(drawn, key=lambda p: (-p["y"], -p["x"], str(p.get("label", ""))))[:_FALLBACK_ROWS]
            table = [(str(p.get("label", "")), "%s · %s" % (num(p["x"]), num(p["y"]))) for p in top]
            text = (strings or {}).get("top_listed") or _STRINGS["top_listed"]
            table.append((text.format(count=len(top)), ""))
    body.extend(live)
    body.extend(_point_labels(labelled, px, py))
    note = ""
    if len(drawn) < len(pts):
        text = (strings or {}).get("showing") or _STRINGS["showing"]
        note = text.format(shown="{:,}".format(len(drawn)), total="{:,}".format(len(pts)))
    return figure(ids, "scatter", title, takeaway, "".join(body), _SCATTER_H, _desc(table, strings), table,
                  labels, note, strings)
