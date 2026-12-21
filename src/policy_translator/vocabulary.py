"""Load and query the runtime vocabulary (vocabulary.yaml)."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Any
import os
import yaml

DEFAULT_PATH = os.path.join(os.path.dirname(__file__), "vocabulary.yaml")


@dataclass(frozen=True)
class Vocabulary:
    action_kinds: Dict[str, str]
    attributes: Dict[str, Dict[str, Any]]
    version: int = 1

    @classmethod
    def load(cls, path: str = DEFAULT_PATH) -> "Vocabulary":
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        return cls(action_kinds=dict(data["action_kinds"]),
                   attributes=dict(data["attributes"]),
                   version=int(data.get("version", 1)))

    def describe(self) -> str:
        """Human/LLM-readable listing used in the compiler prompt."""
        kinds = "\n".join(f"  - {k}: {v}" for k, v in self.action_kinds.items())
        attrs = "\n".join(f"  - {k} ({a['type']}): {a['description']}"
                          for k, a in self.attributes.items())
        return f"Action kinds:\n{kinds}\nAttributes:\n{attrs}"
