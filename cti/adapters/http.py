"""The one place where adapters talk HTTP. Tests replace `send` with a fake."""
import json
import ssl
import urllib.error
import urllib.request

from ..common import PipelineError


class AdapterError(PipelineError):
    pass


def send(method: str, url: str, headers: dict, body: bytes = None, timeout: int = 20, ca_file: str = None):
    """Return (status code, parsed JSON or text). Raises AdapterError if the host cannot be reached."""
    if not url.startswith("https://"):
        raise AdapterError(f"refused: {url.split('?')[0]} is not https")
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise AdapterError(f"could not reach {url.split('?')[0]}: {error}") from error
    text = raw.decode("utf-8", errors="replace")
    try:
        return status, json.loads(text) if text else {}
    except json.JSONDecodeError:
        return status, text


def need_env(env: dict, *names) -> dict:
    """Read required settings from the environment; fail before sending anything."""
    missing = [n for n in names if not env.get(n)]
    if missing:
        raise AdapterError(f"live mode needs environment variable(s): {', '.join(missing)}")
    return {n: env[n] for n in names}


def redact(headers: dict) -> dict:
    return {k: ("<redacted>" if k.lower() == "authorization" else v) for k, v in headers.items()}
