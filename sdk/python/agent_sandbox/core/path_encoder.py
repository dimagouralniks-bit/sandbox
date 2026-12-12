import typing
import urllib.parse

from .jsonable_encoder import jsonable_encoder


def encode_path_param(value: typing.Any) -> str:
    """Encode a value as exactly one URL path segment.

    Every reserved character, including "/", "?", "#" and "%", is
    percent-encoded, and a segment of only dots is encoded so that it is not
    treated as a "." or ".." dot segment when the URL is resolved.
    """
    encoded = urllib.parse.quote(str(jsonable_encoder(value)), safe="")
    if encoded == "":
        raise ValueError("path parameter must not be empty")
    if encoded.strip(".") == "":
        encoded = encoded.replace(".", "%2E")
    return encoded
