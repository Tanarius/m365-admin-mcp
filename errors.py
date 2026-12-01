"""The error type every backend raises when Microsoft Graph says no.

It lives in its own file so server.py can catch it without importing the
Graph backend (and its Microsoft sign-in libraries) in mock mode.
"""


class GraphError(Exception):
    """A Graph problem, already translated into a plain-English message."""
