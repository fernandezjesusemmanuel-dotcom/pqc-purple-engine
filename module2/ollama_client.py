"""Minimal Ollama client (stdlib only). Structured output: the `format` field takes a JSON schema."""
import json
import urllib.error
import urllib.request


class OllamaError(RuntimeError):
    pass


def chat_json(host, model, system, user, schema, timeout=300, seed=42):
    body = {
        "model": model, "stream": False, "format": schema,
        "options": {"temperature": 0, "seed": seed, "num_ctx": 4096},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
    }
    req = urllib.request.Request(host.rstrip("/") + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.load(r)
        return json.loads(data["message"]["content"])
    except (urllib.error.URLError, OSError, KeyError, ValueError) as exc:
        raise OllamaError(f"{type(exc).__name__}: {exc}") from exc
