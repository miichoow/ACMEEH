"""Formats of the certificate export."""

from __future__ import annotations

import csv
import io
import json
from typing import TYPE_CHECKING

from acmeeh.admin.serializers import serialize_certificate

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from acmeeh.models.certificate import Certificate

_COLUMNS = (
    "serial_number",
    "san_values",
    "not_before",
    "not_after",
    "revoked_at",
    "revocation_reason",
    "renewal_requested_at",
    "created_at",
    "account_id",
    "order_id",
    "id",
    "fingerprint",
    "public_key_fingerprint",
)


def certificates_as_ndjson(pages: Iterable[list[Certificate]]) -> Iterator[str]:
    """Yield one JSON object per line, one chunk per page."""
    for page in pages:
        yield "".join(json.dumps(serialize_certificate(c)) + "\n" for c in page)


def certificates_as_csv(pages: Iterable[list[Certificate]]) -> Iterator[str]:
    """Yield a header, then one row per certificate; the names are separated by spaces."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, _COLUMNS)
    writer.writeheader()
    for page in pages:
        for cert in page:
            row = serialize_certificate(cert)
            writer.writerow({**row, "san_values": " ".join(row["san_values"] or [])})
        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate()
