# Auth Server

A Rust authentication server built with Axum, featuring user registration, login, and JWT-based authentication.

## Features

- User registration with bcrypt password hashing
- Login with JWT token generation
- Database-backed JWT validation (verifies user still exists in PostgreSQL)
- Configurable JWT token expiry
- Request validation via the `validator` crate
- Structured logging with `tracing`

## Tech Stack

- **Web framework:** Axum 0.8
- **Database:** PostgreSQL via sqlx 0.9 (compile-time query checks)
- **Authentication:** jsonwebtoken 10.4 (HS256)
- **Password hashing:** bcrypt
- **Validation:** validator 0.19

## Project Structure

```
src/
├── main.rs        # Entry point, router setup, database connection
├── schema.rs      # DB models (User), API schemas (UserResponse, Message, LoginResponse), request DTOs
├── auth.rs        # JWT middleware, AuthenticatedUser extractor, GetPool trait
├── handlers.rs    # Route handlers (register, login, protected, root)
└── extractors.rs  # ValidatedJson extractor (deserialization + validation)
```

## Getting Started

### Prerequisites

- Rust toolchain (edition 2024)
- PostgreSQL running locally (or update `DATABASE_URL`)

### Setup

1. Copy the environment template and configure:

   ```bash
   cp .env.example .env
   ```

2. Edit `.env` with your database credentials and a secure JWT secret key.

3. Run the database migrations:

   ```bash
   sqlx migrate run
   ```

4. Start the server:

   ```bash
   cargo run
   ```

The server will be available at `http://127.0.0.1:3000`.

## API Endpoints

| Method   | Path        | Auth Required | Description          |
|----------|-------------|---------------|----------------------|
| `GET`    | `/`         | No            | Health check         |
| `POST`   | `/register` | No            | Register a new user  |
| `POST`   | `/login`    | No            | Login and get JWT    |
| `GET`    | `/protected`| Yes (JWT)     | Protected resource   |

### Request/Response Examples

**Register** — `POST /register`

```json
{
  "email": "user@example.com",
  "password": "password123"
}
```

Response (201 Created):

```json
{
  "id": "uuid",
  "email": "user@example.com",
  "created_at": "2026-05-28T17:00:00Z",
  "updated_at": "2026-05-28T17:00:00Z"
}
```

**Login** — `POST /login`

```json
{
  "email": "user@example.com",
  "password": "password123"
}
```

Response (200 OK):

```json
{
  "token": "eyJhbGc...",
  "user_id": "uuid"
}
```

**Protected** — `GET /protected`

Headers: `Authorization: Bearer <token>`

Response (200 OK):

```json
{
  "user_id": "uuid",
  "message": "You have access to the protected route."
}
```

## Configuration

| Environment Variable         | Description                        | Default        |
|------------------------------|------------------------------------|----------------|
| `DATABASE_URL`               | PostgreSQL connection string       | *(required)*   |
| `JWT_SECRET_KEY`             | Secret key for JWT signing         | *(required)*   |
| `JWT_TOKEN_EXPIRY_MINUTES`   | JWT token lifetime in minutes      | `24`           |
| `SERVER_HOST`                | Host address to bind to            | `127.0.0.1`    |
| `SERVER_PORT`                | Port to listen on                  | `3000`         |

## Logging

Uses `tracing-subscriber` with the `env-filter` layer. Control log verbosity via the `RUST_LOG` environment variable:

```bash
RUST_LOG=debug cargo run
```

## Validation Errors

The `ValidatedJson` extractor returns specific status codes:

- **400 Bad Request** — JSON deserialization failure (malformed body)
- **422 Unprocessable Entity** — Validation failure (e.g., invalid email format, password too short)

## Build & Check

```bash
cargo check          # Compile check
cargo build          # Build
cargo run            # Run
sqlx migrate run     # Run database migrations
```
