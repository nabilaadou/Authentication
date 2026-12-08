"""
OIDC Authorization Code flow with PKCE (built on OAuth 2.0):

1. The browser visits GET /auth/google. The app creates a random state value
   (to bind the callback to this login attempt) and a PKCE verifier, derives
   its S256 challenge, and saves state and verifier in the session.
2. The app redirects the browser to Google's authorization endpoint with the
   client ID, callback URL, requested scopes, state, and PKCE challenge.
   The "openid" scope makes this an OpenID Connect login; OAuth alone is for
   delegated access, while OIDC adds identity information in an ID token.
3. After the user signs in and consents, Google redirects the browser to
   GET /auth/google/callback with an authorization code and the original state.
4. The app checks state, then sends the code, client credentials, callback URL,
   and original PKCE verifier to Google's token endpoint. Google returns tokens.
5. The app verifies the ID token's signature using Google's published keys and
   checks its audience and issuer before reading its claims.

This example demonstrates the login exchange and ID-token validation; it does
not create an application user/session or use the access token to call an API.
Starlette's default session cookie is signed, not encrypted, so its contents
are readable by the browser user. Do not treat signing as confidentiality.
"""

import os
import dotenv
from urllib.parse import urlencode
import secrets
import hashlib
import base64

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
import jwt
from jwt import PyJWKClient
import httpx

dotenv.load_dotenv()

def get_env(name: str) -> str:
    var = os.environ.get(name)
    if not var:
        raise Exception(f"Environment variable {name} not found.")

    return var

GOOGLE_CLIENT_ID = get_env("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = get_env("GOOGLE_CLIENT_SECRET")
GOOGLE_REDIRECT_URI = get_env("GOOGLE_REDIRECT_URI")
GOOGLE_JWKS_URI = get_env("GOOGLE_JWKS_URI")
SECRET_KEY = get_env("SECRET_KEY")

app = FastAPI()

app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    https_only=True,
    max_age=15 * 60, #15 min
    path="/auth"
)

@app.get("/auth/google")
def login(request: Request):
    '''
    The state parameter protects against CSRF attacks by binding the
    authorization response to the original login request.

    A cryptographically secure random value is stored in the user's
    session and sent to Google's authorization server. Google returns
    the same value as a query parameter in the callback.

    If an attacker tricks a victim into visiting the attacker's callback
    URL, the received state will not match the state stored in the
    victim's session, causing the backend to reject the request.
    '''
    state = secrets.token_urlsafe(32)

    '''
    The code verifier is how we apply the PKCE security extension
    its used to make sure that only the client holding the original
    code verifier can exchange the code for tokens.

    and it does that by intially generating a code_challenger
    by hashing and base64 encoding the code_verifier which is 
    sent to the authorization server.
    
    During the token exchange, the original code verifier is sent
    to the token endpoint. The server derives the code challenge
    using the same algorithm and compares it with the one associated
    with the authorization code. If the values do not match, the 
    token request is rejected.
    '''
    code_verifier = secrets.token_urlsafe(32)
    hashed = hashlib.sha256(code_verifier.encode()).digest()
    code_challenge = base64.urlsafe_b64encode(hashed).decode().rstrip("=") # why remove the '=' from the end, based on the conventions used by PKCE



    request.session["oauth_state"] = state
    request.session["oauth_code_verifier"] = code_verifier

    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "response_type": "code", # specifying the the type of oauth used
        "scope": "openid email profile",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256", # the algo used to hash the code_verifier
    }

    url = (
        "https://accounts.google.com/o/oauth2/v2/auth?"
        + urlencode(params)
    )

    return RedirectResponse(url, status_code=302)

@app.get("/auth/google/callback")
async def google_callback(request: Request, code: str, state: str):
    expected_state = request.session.pop("oauth_state")
    code_verifier = request.session.pop("oauth_code_verifier")

    if not secrets.compare_digest(expected_state, state):
        raise HTTPException(401, "Unauthorized")

    if not code_verifier:
        raise HTTPException(400, "Missing code verifier")

    async with httpx.AsyncClient() as client:
        response = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "redirect_uri": GOOGLE_REDIRECT_URI,
                "code_verifier": code_verifier,
                "grant_type": "authorization_code",
            }
        )

    response.raise_for_status()

    tokens = response.json()
    id_token = tokens['id_token']

    # verifying the id_token is from google using their public keys, and decoding it to get the claims
    jwk_client = PyJWKClient(GOOGLE_JWKS_URI)
    signing_key = jwk_client.get_signing_key_from_jwt(id_token)
    claims = jwt.decode(
        id_token,
        signing_key,
        algorithms=["RS256"],
        audience=GOOGLE_CLIENT_ID,
        issuer=["https://accounts.google.com", "accounts.google.com"],
    )

    print("Decoded ID token:", claims)

    return {"message": "Authentication successful"}