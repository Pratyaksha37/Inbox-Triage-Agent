"""Deterministic HTML/text normalization. No URL retrieval or model calls."""

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

from inbox_agent.models import Message

VOID = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}
DROP = {"script", "style", "head", "template", "noscript", "iframe", "object", "svg"}


def clean(text: str) -> str:
    return "".join(
        c
        for c in unicodedata.normalize("NFKC", text)
        if unicodedata.category(c) not in ("Cf", "Cc", "Cs") or c in "\n\t"
    )


_SAFE_VISIBLE_PROPS = frozenset(
    {
        "color",
        "background",
        "background-color",
        "font-family",
        "font-weight",
        "font-style",
        "font-variant",
        "text-align",
        "text-decoration",
        "line-height",
        "letter-spacing",
        "word-spacing",
        "white-space",
        "vertical-align",
        "margin",
        "margin-top",
        "margin-right",
        "margin-bottom",
        "margin-left",
        "padding",
        "padding-top",
        "padding-right",
        "padding-bottom",
        "padding-left",
        "border",
        "border-top",
        "border-right",
        "border-bottom",
        "border-left",
        "border-color",
        "border-width",
        "border-style",
        "border-radius",
        "border-collapse",
        "width",
        "min-width",
        "max-width",
        "height",
        "min-height",
        "max-height",
        "display",
        "visibility",
        "opacity",
        "font-size",
        "overflow",
        "overflow-x",
        "overflow-y",
        "text-indent",
        "mso-hide",
        "clip-path",
        "position",
        "left",
        "top",
        "right",
        "bottom",
        "list-style",
        "list-style-type",
        "direction",
        "unicode-bidi",
    }
)


def _is_zero_size(val: str) -> bool:
    return bool(re.fullmatch(r"0(?:\.0+)?(?:px|em|rem|pt|%|)", val))


def _is_negative_offscreen(val: str) -> bool:
    return bool(re.search(r"-[1-9]\d{2,}(?:px|em|rem|pt|)", val))


def hidden_style(style: str) -> tuple[bool, bool]:
    """Return (is_hidden_or_undetermined, is_unsupported_css)."""
    value = re.sub(r"\s+|!important", "", style.casefold())
    if not value:
        return False, False
    props = dict(re.findall(r"(?:^|;)([a-z0-9-]+):([^;]+)", value))
    # If there are non-empty declarations that failed to parse as key:value, fail closed.
    for decl in value.split(";"):
        if decl and ":" not in decl:
            return True, True
    for prop in props:
        if prop not in _SAFE_VISIBLE_PROPS:
            return True, True
    if props.get("display") == "none" or (
        "display" in props
        and props["display"]
        not in {
            "block",
            "inline",
            "inline-block",
            "flex",
            "inline-flex",
            "grid",
            "table",
            "table-row",
            "table-cell",
            "list-item",
        }
    ):
        return True, False
    if props.get("visibility") in {"hidden", "collapse"} or (
        "visibility" in props and props["visibility"] != "visible"
    ):
        return True, False
    if "opacity" in props:
        try:
            if float(props["opacity"]) <= 0:
                return True, False
        except ValueError:
            return True, True
    if "font-size" in props and _is_zero_size(props["font-size"]):
        return True, False
    if props.get("mso-hide") == "all":
        return True, False
    if "clip-path" in props and props["clip-path"] != "none":
        return True, False
    if "text-indent" in props and _is_negative_offscreen(props["text-indent"]):
        return True, False
    for edge in ("left", "top", "right", "bottom", "margin-left", "margin-top"):
        if edge in props and _is_negative_offscreen(props[edge]):
            return True, False
    if (
        props.get("overflow") == "hidden"
        or props.get("overflow-x") == "hidden"
        or props.get("overflow-y") == "hidden"
    ):
        for dim in ("max-height", "height", "max-width", "width"):
            if dim in props and _is_zero_size(props[dim]):
                return True, False
    aliases = {
        "#fff": "white",
        "#ffffff": "white",
        "rgb(255,255,255)": "white",
        "#000": "black",
        "#000000": "black",
        "rgb(0,0,0)": "black",
    }
    foreground = props.get("color")
    background = props.get("background-color", props.get("background"))
    if foreground == "transparent":
        return True, False
    if (
        foreground
        and background
        and aliases.get(foreground, foreground) == aliases.get(background, background)
    ):
        return True, False
    return False, False


class VisibleText(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []
        self.parts: list[str] = []
        self.flags: set[str] = set()
        self.anchor: tuple[str, int] | None = None
        self.rules: dict[str, str] = {}
        self.color_stack: list[tuple[str, str]] = []
        for stylesheet in re.findall(r"<style\b[^>]*>(.*?)</style\s*>", source, re.I | re.S):
            if "@" in stylesheet:
                self.flags.add("unsupported_css")
            for selectors, style in re.findall(r"([^{}]+)\{([^{}]*)\}", stylesheet):
                for selector in selectors.split(","):
                    selector = selector.strip()
                    if re.fullmatch(r"[.#][\w-]+", selector):
                        self.rules[selector] = self.rules.get(selector, "") + ";" + style
                    else:
                        self.flags.add("unsupported_css")
        self.feed(source)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = dict(attrs)
        selectors = {"." + c for c in (attr.get("class") or "").split()}
        selectors.add("#" + (attr.get("id") or ""))
        if tag == "link" and "stylesheet" in (attr.get("rel") or "").lower():
            self.flags.add("unsupported_css")
        style = ";".join(self.rules[key] for key in sorted(selectors) if key in self.rules)
        style += ";" + (attr.get("style") or "")
        props: dict[str, str] = dict(
            re.findall(r"(?:^|;)\s*([a-z0-9-]+)\s*:\s*([^;]+)", style.lower())
        )
        inherited = self.color_stack[-1] if self.color_stack else ("black", "white")
        foreground = props.get("color", inherited[0])
        background = props.get("background-color", props.get("background", inherited[1]))
        effective = f"color:{foreground};background-color:{background};" + style
        style_hidden, unsupported = hidden_style(effective)
        if unsupported:
            self.flags.add("unsupported_css")
        hidden = (
            any(value for _, value in self.stack)
            or tag in DROP
            or "hidden" in attr
            or (attr.get("aria-hidden") or "").lower() == "true"
            or style_hidden
        )
        if hidden:
            self.flags.add("hidden_content_removed")
        if tag not in VOID:
            self.stack.append((tag, hidden))
            self.color_stack.append((foreground, background))
        if not hidden and tag in {"p", "div", "br", "li", "tr"}:
            self.parts.append("\n")
        if tag == "a" and not hidden:
            self.anchor = (attr.get("href") or "", len(self.parts))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self.anchor:
            href, start = self.anchor
            anchor = "".join(self.parts[start:])
            try:
                url = urlsplit(href)
                domain = url.hostname if url.scheme in ("http", "https") else None
                if domain:
                    domain = domain.encode("idna").decode().lower()
                    claimed = re.search(r"(?:https?://)?([\w-]+(?:\.[\w-]+)+)", anchor)
                    if claimed and claimed.group(1).lower() != domain:
                        self.flags.add("link_domain_mismatch")
                    self.parts.append(f" [link domain: {domain}]")
                else:
                    self.flags.add("unsupported_link")
            except (ValueError, UnicodeError):
                self.flags.add("invalid_link")
            self.anchor = None
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                del self.color_stack[index:]
                break

    def handle_data(self, data: str) -> None:
        if not any(hidden for _, hidden in self.stack):
            self.parts.append(data)

    def handle_comment(self, data: str) -> None:
        self.flags.add("comments_removed")


@dataclass(frozen=True)
class Sanitized:
    text: str
    digest: str
    flags: tuple[str, ...]


def sanitize(message: Message, max_chars: int = 24000) -> Sanitized:
    if max_chars < 1:
        raise ValueError("invalid_size_limit")
    flags: set[str] = set()
    bodies = [message.text_body]
    if message.html_body:
        parser = VisibleText(message.html_body)
        bodies.append("".join(parser.parts))
        flags.update(parser.flags)
    text = clean("\n".join(bodies))
    if len(text) > max_chars:
        flags.add("truncated")
    text = text[:max_chars]
    return Sanitized(text, hashlib.sha256(text.encode()).hexdigest(), tuple(sorted(flags)))
