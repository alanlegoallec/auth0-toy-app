# Minimal Auth0 Learning App

A simple web application to learn Auth0 basics with FastAPI backend and plain HTML/JavaScript frontend.

## Setup

### 1. Install Dependencies

**Using uv (recommended - better dependency resolution):**

```bash
uv sync
```

Or if you prefer pip:

```bash
pip install -r requirements.txt
```

### 2. Configure Auth0

1. Go to [Auth0 Dashboard](https://manage.auth0.com/)

2. **Create a new Application:**

   - Go to **Applications** → **Applications** (left sidebar)
   - Click **Create Application**
   - Choose **Regular Web Application** (not Single Page Application)
   - After creation, note down:
     - **Domain**: Found at the top of the Application settings page (e.g., `your-tenant.auth0.com`)
     - **Client ID**: Found in the Application settings page
     - **Client Secret**: Click "Show" to reveal it (keep this secret!)

3. **Create a new API (for the audience):**
   - Go to **Applications** → **APIs** (left sidebar)
   - Click **Create API**
   - Fill in:
     - **Name**: e.g., "My Learning API"
     - **Identifier**: This is your **API Identifier (audience)** - use something like `https://my-learning-api` (doesn't need to be a real URL)
     - **Signing Algorithm**: RS256 (default)
   - After creation, the **Identifier** is shown at the top of the API settings page - this is your `AUTH0_AUDIENCE` value

### 3. Configure Application URLs in Auth0

In your Auth0 Application settings:

- **Allowed Callback URLs**: `http://localhost:8000/callback`
- **Allowed Logout URLs**: `http://localhost:8000`
- **Allowed Web Origins**: `http://localhost:8000`

### 4. Create Environment File

Copy `.env.example` to `.env` and fill in your Auth0 credentials:

```bash
cp .env.example .env
```

Edit `.env` with your Auth0 values:

```
AUTH0_DOMAIN=your-tenant.auth0.com
AUTH0_CLIENT_ID=your_client_id
AUTH0_CLIENT_SECRET=your_client_secret
AUTH0_AUDIENCE=your_api_identifier
SECRET_KEY=generate_a_random_secret_key
BASE_URL=http://localhost:8000
```

### 5. Run the Application

**Using uv:**

```bash
uv run uvicorn app:app --reload
```

Or directly:

```bash
uvicorn app:app --reload
```

Open your browser to `http://localhost:8000`

## How It Works

### Authentication Flow

1. **Login** (`/login`): User clicks login → redirects to Auth0 login page
2. **Callback** (`/callback`): Auth0 redirects back with authorization code → server exchanges code for tokens → stores tokens in session cookie
3. **User Info** (`/user`): Protected endpoint that decodes JWT token and returns user information
4. **Logout** (`/logout`): Clears session and redirects to Auth0 logout

### Key Components

- **Authorization Code Flow**: Standard OAuth2 flow for web applications
- **Session Management**: Tokens stored in signed HTTP-only cookies
- **JWT Tokens**: ID token contains user information (email, name, etc.)
- **Protected Routes**: `/user` endpoint requires valid session

## Learning Points

1. **OAuth2 Authorization Code Flow**: The most secure flow for server-side applications
2. **Token Exchange**: Authorization code is exchanged for access token and ID token
3. **Session Storage**: Tokens stored server-side in signed cookies (more secure than client-side)
4. **JWT Validation**: ID tokens are JWTs that can be decoded to get user information
