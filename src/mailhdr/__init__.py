"""mailhdr: offline email header analyzer.

The names in ``__all__`` are the public library API. The submodules (``mailhdr.hops``,
``mailhdr.auth``, ``mailhdr.loader``, ...) are importable but internal: their names and
signatures may change in any release.
"""

__version__ = "0.4.0"

from mailhdr.api import analyze_bytes, iter_reports, iter_reports_bytes  # noqa: E402
from mailhdr.loader import LoaderError, MboxSplit  # noqa: E402
from mailhdr.model import (  # noqa: E402
    Address,
    Artifact,
    AuthResult,
    DkimSig,
    Hop,
    IpClass,
    QueryParam,
    Report,
    Subject,
)
from mailhdr.output.json_out import report_to_dict, report_to_json, write_jsonl  # noqa: E402
from mailhdr.output.text import format_report, write_text  # noqa: E402

__all__ = [
    "__version__",
    "analyze_bytes",
    "iter_reports",
    "iter_reports_bytes",
    "LoaderError",
    "MboxSplit",
    "Report",
    "Hop",
    "AuthResult",
    "DkimSig",
    "Address",
    "Artifact",
    "QueryParam",
    "Subject",
    "IpClass",
    "report_to_dict",
    "report_to_json",
    "write_jsonl",
    "format_report",
    "write_text",
]
