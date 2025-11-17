from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
import os
import requests
from jose import jwt, jwk
from jose.exceptions import JWTError
from dotenv import load_dotenv
from itsdangerous import URLSafeTimedSerializer
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

load_dotenv()

app = FastAPI()

# Auth0 configuration
AUTH0_DOMAIN = os.getenv("AUTH0_DOMAIN")
AUTH0_CLIENT_ID = os.getenv("AUTH0_CLIENT_ID")
AUTH0_CLIENT_SECRET = os.getenv("AUTH0_CLIENT_SECRET")
AUTH0_AUDIENCE = os.getenv("AUTH0_AUDIENCE")
BASE_URL = os.getenv("BASE_URL", "http://localhost:8000")
SECRET_KEY = os.getenv("SECRET_KEY", "change-this-secret-key")

# Log configuration (without secrets)
logger.info("=== Application Configuration ===")
logger.info(f"AUTH0_DOMAIN: {AUTH0_DOMAIN}")
client_id_preview = f"{AUTH0_CLIENT_ID[:10]}..." if AUTH0_CLIENT_ID else "NOT SET"
logger.info(f"AUTH0_CLIENT_ID: {client_id_preview}")
logger.info(f"AUTH0_CLIENT_SECRET: {'SET' if AUTH0_CLIENT_SECRET else 'NOT SET'}")
logger.info(f"AUTH0_AUDIENCE: {AUTH0_AUDIENCE}")
logger.info(f"BASE_URL: {BASE_URL}")
secret_status = (
    "SET"
    if SECRET_KEY and SECRET_KEY != "change-this-secret-key"
    else "NOT SET (using default)"
)
logger.info(f"SECRET_KEY: {secret_status}")

# Session serializer
serializer = URLSafeTimedSerializer(SECRET_KEY)

# Simple in-memory database: user_id -> data
user_db = {}

# Cache JWKS (in production, refresh periodically)
jwks_cache = None


def get_jwks():
    """Get Auth0's public keys for verifying tokens"""
    global jwks_cache
    if jwks_cache is None:
        jwks_url = f"https://{AUTH0_DOMAIN}/.well-known/jwks.json"
        logger.info(f"Fetching JWKS from: {jwks_url}")
        try:
            response = requests.get(jwks_url)
            response.raise_for_status()
            jwks_cache = response.json()
            key_count = len(jwks_cache.get("keys", []))
            logger.info(f"JWKS fetched successfully, {key_count} keys found")
        except Exception as e:
            logger.error(f"Failed to fetch JWKS: {str(e)}")
            raise
    return jwks_cache


def verify_token(token: str, audience: str = None):
    """
    Properly verify JWT token signature with Auth0's public key.
    Verifies: signature, expiration, audience, and issuer.
    """
    try:
        # Get token header to find the key ID (kid)
        unverified_header = jwt.get_unverified_header(token)
        kid = unverified_header.get("kid")
        logger.debug(f"Token kid: {kid}")

        if not kid:
            logger.error("Token missing key ID")
            raise HTTPException(status_code=401, detail="Token missing key ID")

        # Get JWKS and find the matching key
        jwks = get_jwks()
        key = None
        for jwk_key in jwks["keys"]:
            if jwk_key["kid"] == kid:
                key = jwk_key
                break

        if not key:
            logger.error(f"Unable to find matching key for kid: {kid}")
            raise HTTPException(status_code=401, detail="Unable to find matching key")

        # Convert JWK to RSA key
        rsa_key = jwk.construct(key)
        expected_audience = audience or AUTH0_AUDIENCE
        expected_issuer = f"https://{AUTH0_DOMAIN}/"
        logger.debug(
            f"Verifying token with audience: {expected_audience}, "
            f"issuer: {expected_issuer}"
        )

        # Verify and decode token with signature verification
        # This verifies: signature, expiration, audience, issuer
        claims = jwt.decode(
            token,
            rsa_key,
            algorithms=["RS256"],
            audience=expected_audience,
            issuer=expected_issuer,
        )

        logger.info(f"Token verified successfully for user: {claims.get('sub')}")
        return claims
    except jwt.ExpiredSignatureError:
        logger.warning("Token has expired")
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.JWTClaimsError as e:
        logger.error(f"Invalid token claims: {str(e)}")
        raise HTTPException(status_code=401, detail=f"Invalid token claims: {str(e)}")
    except JWTError as e:
        logger.error(f"Token validation failed: {str(e)}")
        raise HTTPException(
            status_code=401, detail=f"Token validation failed: {str(e)}"
        )


# Serve HTML frontend
@app.get("/", response_class=HTMLResponse)
async def read_root():
    with open("index.html", "r") as f:
        return HTMLResponse(content=f.read())


# Step 1: Login - redirects to Auth0
@app.get("/login")
async def login():
    auth_url = (
        f"https://{AUTH0_DOMAIN}/authorize"
        f"?response_type=code"
        f"&client_id={AUTH0_CLIENT_ID}"
        f"&redirect_uri={BASE_URL}/callback"
        f"&scope=openid profile email"
        f"&audience={AUTH0_AUDIENCE}"
    )
    logger.info(f"Redirecting to Auth0 login: {auth_url}")
    return RedirectResponse(url=auth_url)


# Step 2: Callback - receives code from Auth0, exchanges for tokens
@app.get("/callback")
async def callback(
    request: Request,
    code: str = None,
    error: str = None,
    error_description: str = None,
):
    code_status = "present" if code else "missing"
    logger.info(f"Callback received - code: {code_status}, error: {error}")

    # Handle Auth0 errors
    if error:
        error_msg = f"Auth0 error: {error}"
        if error_description:
            error_msg += f" - {error_description}"
        logger.error(error_msg)
        raise HTTPException(status_code=400, detail=error_msg)

    if not code:
        logger.error("Missing authorization code in callback")
        raise HTTPException(status_code=400, detail="Missing authorization code")

    # Exchange code for tokens
    token_url = f"https://{AUTH0_DOMAIN}/oauth/token"
    token_data = {
        "grant_type": "authorization_code",
        "client_id": AUTH0_CLIENT_ID,
        "client_secret": AUTH0_CLIENT_SECRET,
        "code": code,
        "redirect_uri": f"{BASE_URL}/callback",
    }

    logger.info(f"Exchanging code for tokens at: {token_url}")
    logger.debug(f"Redirect URI: {token_data['redirect_uri']}")

    try:
        response = requests.post(token_url, json=token_data)
        logger.info(f"Token exchange response status: {response.status_code}")

        if response.status_code != 200:
            error_detail = response.text
            logger.error(f"Token exchange failed: {error_detail}")
            raise HTTPException(
                status_code=400,
                detail=f"Token exchange failed: {error_detail}",
            )

        tokens = response.json()
        access_token = tokens.get("access_token")
        id_token = tokens.get("id_token")

        if not access_token or not id_token:
            logger.error("Missing tokens in response")
            raise HTTPException(status_code=400, detail="Missing tokens in response")

        logger.info("Tokens received successfully, creating session")

        # Store tokens in session (using signed cookie)
        session_data = serializer.dumps(
            {"access_token": access_token, "id_token": id_token}
        )
        redirect = RedirectResponse(url="/")
        redirect.set_cookie(key="session", value=session_data, httponly=True)

        logger.info("Session cookie set, redirecting to home")
        return redirect
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error in callback: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}")


# Step 3: Protected endpoint - returns user info
@app.get("/user")
async def get_user(request: Request):
    logger.info("HIT /user", extra={"path": str(request.url)})
    logger.info("GET /user - Checking authentication")

    # Get session from cookie
    session_cookie = request.cookies.get("session")
    if not session_cookie:
        logger.warning("No session cookie found")
        raise HTTPException(status_code=401, detail="Not authenticated")

    try:
        session_data = serializer.loads(session_cookie, max_age=3600)
        id_token = session_data.get("id_token")
        logger.debug("Session cookie loaded successfully")
    except Exception as e:
        logger.error(f"Failed to load session: {str(e)}")
        raise HTTPException(status_code=401, detail="Invalid session")

    if not id_token:
        logger.error("No ID token in session")
        raise HTTPException(status_code=401, detail="No token found")

    # Properly verify ID token signature with Auth0's public key
    try:
        logger.info("Verifying ID token")
        claims = verify_token(id_token, audience=AUTH0_CLIENT_ID)
        user_email = claims.get("email", claims.get("sub"))
        logger.info(f"User authenticated: {user_email}")
        return {"user": claims}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Token validation failed: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=401, detail=f"Token validation failed: {str(e)}"
        )


# Step 4: Logout - clears session and redirects to Auth0 logout
@app.get("/logout")
async def logout():
    logger.info("Logout requested")
    logout_url = (
        f"https://{AUTH0_DOMAIN}/v2/logout"
        f"?client_id={AUTH0_CLIENT_ID}"
        f"&returnTo={BASE_URL}"
    )
    logger.info(f"Redirecting to Auth0 logout: {logout_url}")
    redirect = RedirectResponse(url=logout_url)
    redirect.delete_cookie(key="session")
    logger.info("Session cookie deleted")
    return redirect


# Helper: Validate access token and return user_id
def validate_access_token(request: Request):
    logger.debug("Validating access token")
    session_cookie = request.cookies.get("session")
    if not session_cookie:
        logger.warning("No session cookie for access token validation")
        raise HTTPException(status_code=401, detail="Not authenticated")

    try:
        session_data = serializer.loads(session_cookie, max_age=3600)
        access_token = session_data.get("access_token")
        logger.debug("Session loaded, extracting access token")
    except Exception as e:
        logger.error(f"Failed to load session: {str(e)}")
        raise HTTPException(status_code=401, detail="Invalid session")

    if not access_token:
        logger.error("No access token in session")
        raise HTTPException(status_code=401, detail="No access token found")

    # Properly verify access token signature with Auth0's public key
    # This verifies: signature, expiration, audience, issuer
    logger.debug("Verifying access token")
    claims = verify_token(access_token, audience=AUTH0_AUDIENCE)
    user_id = claims.get("sub")
    logger.debug(f"Access token validated for user: {user_id}")
    return user_id


# Protected API endpoint - uses ACCESS TOKEN (the real Auth0 use case!)
@app.get("/api/data")
async def get_user_data(request: Request):
    logger.info("GET /api/data - Accessing protected resource")
    user_id = validate_access_token(request)
    # Return user's data from database (or empty dict if new user)
    default_data = {"message": "No data yet"}
    data = user_db.get(user_id, default_data)
    logger.info(f"Returning data for user: {user_id}")
    return {"user_id": user_id, "data": data}


@app.post("/api/data")
async def save_user_data(request: Request):
    logger.info("POST /api/data - Saving data to protected resource")
    user_id = validate_access_token(request)
    body = await request.json()
    # Save data for this user
    user_db[user_id] = body.get("data", {})
    logger.info(f"Data saved for user: {user_id}")
    return {"user_id": user_id, "data": user_db[user_id], "message": "Data saved"}
