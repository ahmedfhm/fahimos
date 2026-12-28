"""Presentation-only translations. Audit records and identifiers remain stable."""
from dataclasses import replace
from functools import lru_cache
import json
from textual.app import active_app
from textual.screen import Screen

from .catalog import CONTENT


@lru_cache(maxsize=1)
def german():
    return json.loads((CONTENT / "de.json").read_text(encoding="utf-8"))


def tr(text):
    if not text or getattr(active_app.get(None), "lang", "en") != "de":
        return text
    key = text.strip()
    value = german().get(key)
    return text.replace(key, value, 1) if value else text


class LocalScreen(Screen):
    @property
    def active_bindings(self):
        bindings = super().active_bindings
        return {key: item._replace(binding=replace(item.binding, description=tr(item.binding.description)))
                for key, item in bindings.items()}
