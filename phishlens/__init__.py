"""PhishLens: plain-English verdicts for email headers, .eml/.mbox files, and URLs.

Core analysis is lexical and in memory. It never sends mail, never fetches a
URL, never makes DNS queries, and defangs every URL and domain in output.
"""

from .headers import analyze_headers
from .inbox import inspect_file, scan_directory
from .urls import analyze_text, analyze_url

__all__ = ["analyze_headers", "analyze_url", "analyze_text", "inspect_file", "scan_directory"]
__version__ = "2.0.0"
