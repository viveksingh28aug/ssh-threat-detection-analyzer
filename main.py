#!/usr/bin/env python3
"""Replit-friendly entrypoint for the browser app."""

import os

from app import app


if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
