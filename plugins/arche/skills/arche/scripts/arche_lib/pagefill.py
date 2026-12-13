"""Fill an HTML page template without joining its large parts into one string."""
from string import Template


def fill_template(template, values):
    """`string.Template.substitute` as a list of pieces; a list value is spliced in piece by piece.

    The report is written piece by piece, so its largest parts are never copied into one string."""
    chunks, start = [], 0
    for match in Template.pattern.finditer(template):
        chunks.append(template[start:match.start()])
        name = match.group("named") or match.group("braced")
        if name is not None:
            value = values[name]
            chunks.extend(map(str, value) if isinstance(value, list) else [str(value)])  # as substitute does
        elif match.group("escaped") is not None:
            chunks.append(Template.delimiter)
        else:
            raise ValueError(f"invalid placeholder in report template at offset {match.start()}")
        start = match.end()
    chunks.append(template[start:])
    return chunks
