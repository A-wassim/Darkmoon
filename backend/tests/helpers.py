"""Shared by the tests. Not in conftest.py: importing that by name would run its setup a second time."""
import httpx

PASSWORD = "correct horse battery"


def fake_api(monkeypatch, routes, seen=None):
    def handler(request):
        if seen is not None:
            seen.append(request)
        data = routes.get(request.url.path)
        return httpx.Response(404) if data is None else data if isinstance(data, httpx.Response) else httpx.Response(200, json=data)
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**{k: v for k, v in kw.items() if k != "proxy"}, transport=httpx.MockTransport(handler)))
