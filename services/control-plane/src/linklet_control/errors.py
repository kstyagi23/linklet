from dataclasses import dataclass, field
from typing import Any


@dataclass
class Problem(Exception):
    status: int
    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def body(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message, **self.details}}


def missing() -> Problem:
    return Problem(404, "not_found", "The requested object is not available.")


def forbidden() -> Problem:
    return Problem(403, "forbidden", "This operation is not authorized.")
