# ruff: ignore[implicit-namespace-package]

import base64
from html import escape
from typing import Annotated
from urllib.parse import urlencode

from fastapi import FastAPI, Form, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, RedirectResponse

app = FastAPI(openapi_url=None)


@app.get("/authorize")
def authorize_page(
    redirect_uri: Annotated[str, Query()],
    state: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    state_input = (
        f'<input type="hidden" name="state" value="{escape(state)}">'
        if state is not None
        else ""
    )
    return HTMLResponse(f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Dev IdP</title>
</head>
<body>
<h1>Dev IdP</h1>
<form method="post" action="/authorize">
<input type="hidden" name="redirect_uri" value="{escape(redirect_uri)}">
{state_input}
<label>Sign in as <input name="username" required autofocus></label>
<button type="submit">Continue</button>
</form>
</body>
</html>""")


@app.post("/authorize")
def authorize(
    username: Annotated[str, Form()],
    redirect_uri: Annotated[str, Form()],
    state: Annotated[str | None, Form()] = None,
) -> RedirectResponse:
    params = {"code": base64.urlsafe_b64encode(username.strip().encode(), padded=False)}
    if state is not None:
        params["state"] = state
    return RedirectResponse(f"{redirect_uri}?{urlencode(params)}", status_code=303)


@app.post("/token")
def token(code: Annotated[str, Form()]) -> dict[str, str]:
    return {"access_token": code, "token_type": "bearer"}


@app.get("/user")
def user(authorization: Annotated[str, Header()]) -> dict[str, str]:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    username = base64.urlsafe_b64decode(token, padded=False).decode()
    return {"id": username, "login": username, "pronouns": "any/all"}
