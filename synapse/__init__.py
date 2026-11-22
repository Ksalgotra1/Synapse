"""SYNAPSE — autonomous security discovery, validation, and verified remediation."""

from __future__ import annotations

import os


# Prevent LiteLLM from attempting synchronous remote GitHub cost-map fetches on startup.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

__version__ = "0.1.0"

__all__ = ["__version__"]
