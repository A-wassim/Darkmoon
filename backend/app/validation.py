import re
from typing import Annotated

from pydantic import AfterValidator

EMAIL = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+")
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{1,62}")


def email(value: str) -> str:
    value = value.strip().lower()
    if len(value) > 254 or not EMAIL.fullmatch(value):
        raise ValueError("not a valid email address")
    return value


def optional_email(value: str) -> str:
    return email(value) if value.strip() else ""


Email = Annotated[str, AfterValidator(email)]
OptionalEmail = Annotated[str, AfterValidator(optional_email)]


def indicator_value(kind: str, value: str) -> str:
    value = " ".join(value.split())
    if kind == "email":
        return email(value)
    if kind == "domain":
        value = re.sub(r"^https?://", "", value.lower()).split("/")[0].removeprefix("www.")
        if not DOMAIN.fullmatch(value):
            raise ValueError("not a valid domain, expected something like example.com")
        return value
    if not 3 <= len(value) <= 254:
        raise ValueError("must be 3 to 254 characters")
    return value.lower() if kind == "group" else value
