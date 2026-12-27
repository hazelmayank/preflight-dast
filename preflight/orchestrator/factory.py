"""Build an Orchestrator from a config file: gateway, LLM client (per llm.yaml), state."""

from __future__ import annotations

import os
from pathlib import Path

from preflight.llm import LLMClient, LLMError, RecordedLLM, RulesOnly, load_llm_config
from preflight.llm.anthropic import AnthropicLLM
from preflight.llm.groq import GroqLLM
from preflight.recon.har_parser import HarError, load_steps
from preflight.safety.gateway import SAFETY_DIR, Gateway

from .config import Config, ConfigError, load_config
from .machine import Orchestrator

SCOPE = SAFETY_DIR / "scope.yaml"
LIVE = {"anthropic": (AnthropicLLM, "ANTHROPIC_API_KEY"), "groq": (GroqLLM, "GROQ_API_KEY")}


def make_llm(cfg: Config, gateway: Gateway) -> LLMClient:
    conf = load_llm_config()
    if conf["provider"] == "recorded":
        return RecordedLLM(cfg.recordings_dir)
    if conf["provider"] == "none":
        return RulesOnly()
    if conf["provider"] in LIVE:
        client, key_name = LIVE[conf["provider"]]
        if not (key := os.environ.get(key_name, "").strip()):
            raise LLMError(f"provider is {conf['provider']!r} but {key_name} is not set")
        return client(gateway, key, **conf["live"][conf["provider"]])
    raise LLMError(f"unknown provider {conf['provider']!r}")


def build(config_path: Path | str, scope_path: Path | str = SCOPE) -> Orchestrator:
    """``scope_path``: another scope file for this run, such as demo/live.scope.yaml, which adds the model
    provider. Whatever it says, it can only narrow the hard ceiling."""
    cfg = load_config(config_path)
    try:
        load_steps(cfg.har, profile=cfg.profile)  # an unusable HAR stops the run here, before any request
    except HarError as exc:
        raise ConfigError(f"inputs.har: {exc}") from None
    gateway = Gateway(out_dir=cfg.out_dir, scope_path=scope_path, login_path=cfg.profile.login_path)
    return Orchestrator(cfg, gateway, make_llm(cfg, gateway))
