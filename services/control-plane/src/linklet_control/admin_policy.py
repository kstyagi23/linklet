from typing import Annotated

from pydantic import Field

from .errors import Problem
from .schemas import Register
from .settings import Settings


class _InsecureBootstrap(Register):
    password: Annotated[
        str,
        Field(
            min_length=1,
            max_length=128,
            repr=False,
            json_schema_extra={"format": "password", "writeOnly": True},
        ),
    ]


def password_model(settings: Settings, insecure_password: bool) -> type[Register]:
    if insecure_password and settings.environment != "development":
        raise Problem(
            422,
            "insecure_password_override_forbidden",
            "INSECURE_PASS is allowed only for development offline administrator setup. Unset it in production.",
        )
    return _InsecureBootstrap if insecure_password else Register
