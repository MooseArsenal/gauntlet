"""A stand-in for the Anthropic SDK client, so no test ever reaches the network.

``install`` configures the provider env, replaces ``app.llm._client`` and
returns the fake; ``fake.calls`` holds the keyword arguments of every
``messages.create`` call, which is how tests inspect exactly what would have
been sent.
"""
import json
from types import SimpleNamespace


class FakeClient:
    def __init__(self, reply=None, stop_reason="end_turn", exc=None, usage=(120, 40)):
        self.reply, self.stop_reason, self.exc, self.usage = reply, stop_reason, exc, usage
        self.calls = []
        self.messages = self

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.exc is not None:
            raise self.exc
        text = self.reply if isinstance(self.reply, str) else json.dumps(self.reply)
        return SimpleNamespace(
            stop_reason=self.stop_reason,
            content=[SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)],
            usage=SimpleNamespace(input_tokens=self.usage[0], output_tokens=self.usage[1],
                                  cache_creation_input_tokens=0, cache_read_input_tokens=0),
        )

    # -- what was sent -------------------------------------------------------
    @property
    def last(self) -> dict:
        return self.calls[-1]

    def user_text(self, i: int = -1) -> str:
        return self.calls[i]["messages"][0]["content"]

    def system_text(self, i: int = -1) -> str:
        return "\n".join(b["text"] for b in self.calls[i]["system"])

    def everything(self, i: int = -1) -> str:
        return self.system_text(i) + "\n" + self.user_text(i)


def install(monkeypatch, reply=None, **kwargs) -> FakeClient:
    from app import llm

    fake = FakeClient(reply, **kwargs)
    monkeypatch.setenv("GAUNTLET_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("GAUNTLET_LLM_API_KEY", "test-key-not-real")
    monkeypatch.setattr(llm, "_client", lambda: fake)
    return fake
