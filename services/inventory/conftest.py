"""Pytest setup: api.py refuses to start without AUTH_MODE, so set it before any test imports it."""

import os

os.environ.setdefault("AUTH_MODE", "service")
