"""Tiered LLM client with provider abstraction."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, Optional

from semgraph.config import LLMConfig, LLMProvider, ModelTier

logger = logging.getLogger(__name__)


class LLMClient:
    """Model-agnostic LLM client with cost-tier routing."""

    def __init__(self, config: LLMConfig):
        self.config = config
        self._anthropic = None
        self._openai = None

    def _get_anthropic(self):
        if self._anthropic is None:
            try:
                import anthropic
                self._anthropic = anthropic.Anthropic(api_key=self.config.api_key or None)
            except ImportError:
                raise RuntimeError("anthropic package not installed. Run: pip install anthropic")
        return self._anthropic

    def _get_openai(self):
        if self._openai is None:
            try:
                import openai
                kwargs = {}
                if self.config.api_key:
                    kwargs["api_key"] = self.config.api_key
                if self.config.base_url:
                    kwargs["base_url"] = self.config.base_url
                self._openai = openai.OpenAI(**kwargs)
            except ImportError:
                raise RuntimeError("openai package not installed. Run: pip install openai")
        return self._openai

    def query(self, prompt: str, tier: ModelTier, system: str = "") -> str:
        """Send a text prompt and get a text response."""
        model = self.config.model_for_tier(tier)
        max_tokens = self.config.max_tokens_for_tier(tier)

        logger.info(f"LLM query: tier={tier.value}, model={model}, prompt_len={len(prompt)}")

        if self.config.provider == LLMProvider.ANTHROPIC:
            return self._query_anthropic(prompt, model, max_tokens, system)
        elif self.config.provider in (LLMProvider.OPENAI, LLMProvider.LOCAL):
            return self._query_openai(prompt, model, max_tokens, system)
        else:
            raise ValueError(f"Unknown provider: {self.config.provider}")

    def query_structured(self, prompt: str, tier: ModelTier, system: str = "") -> Dict[str, Any]:
        """Send a prompt expecting JSON back. Strips markdown fences if present."""
        raw = self.query(prompt, tier, system)
        return _parse_json_response(raw)

    def _query_anthropic(
        self, prompt: str, model: str, max_tokens: int, system: str
    ) -> str:
        client = self._get_anthropic()
        kwargs = {
            "model": model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system:
            kwargs["system"] = system
        response = client.messages.create(**kwargs)
        return response.content[0].text

    def _query_openai(
        self, prompt: str, model: str, max_tokens: int, system: str
    ) -> str:
        client = self._get_openai()
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        response = client.chat.completions.create(
            model=model,
            max_tokens=max_tokens,
            messages=messages,
        )
        return response.choices[0].message.content


def _parse_json_response(text: str) -> Dict[str, Any]:
    """Parse JSON from LLM response, stripping markdown fences if present."""
    text = text.strip()
    # Strip markdown code fences
    match = re.search(r"```(?:json)?\s*\n?(.*?)\n?\s*```", text, re.DOTALL)
    if match:
        text = match.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        logger.warning(f"Failed to parse JSON from LLM response: {text[:200]}")
        return {"raw_response": text, "parse_error": True}
