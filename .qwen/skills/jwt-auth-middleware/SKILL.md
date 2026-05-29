---
name: jwt-auth-middleware
description: Pattern for building a JWT auth extractor in axum 0.8 that validates users against a PostgreSQL database
source: auto-skill
extracted_at: '2026-05-29T05:24:33.344Z'
---

# JWT Auth Middleware with Database Verification

## Approach

Build a custom `FromRequestParts` extractor that decodes a JWT Bearer token and verifies the user exists in the database before granting access.

## Key Steps

1. **Define a state access trait** (`GetPool`) to abstract pool access from the generic state parameter:
   ```rust
   pub trait GetPool {
       fn pool(&self) -> &PgPool;
   }
   impl GetPool for PgPool {
       fn pool(&self) -> &PgPool { self }
   }
   ```

2. **Create an `AuthenticatedUser` struct** to carry the extracted user ID:
   ```rust
   #[derive(Debug, Clone)]
   pub struct AuthenticatedUser {
       pub user_id: uuid::Uuid,
   }
   ```

3. **Implement `FromRequestParts`** for the extractor:
   ```rust
   impl<S> FromRequestParts<S> for AuthenticatedUser
   where
       S: GetPool + Send + Sync,
   {
       type Rejection = (StatusCode, &'static str);

       async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
           // 1. Extract and validate Bearer token
           // 2. Decode JWT using jsonwebtoken
           // 3. Query DB to verify user exists: SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)
           // 4. Return AuthenticatedUser or 401
       }
   }
   ```

## Critical Pitfall: axum 0.8 State Type in FromRequestParts

In axum 0.8, when you configure the router with `.with_state(pool)` where `pool: PgPool`, the generic `S` parameter in `FromRequestParts` is the **raw state type** (`PgPool`), **not** `State<PgPool>`.

- **Wrong**: Implementing the trait for `State<PgPool>` — this won't be found by the extractor
- **Right**: Implementing `GetPool` for `PgPool` directly, since `S = PgPool`

## Usage

```rust
async fn protected_handler(user: AuthenticatedUser) -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({
        "user_id": user.user_id.to_string(),
    })))
}

Router::new()
    .route("/protected", get(protected_handler))
    .with_state(pool)
```

## Token Generation (Login)

```rust
let claims = Claims {
    sub: user.id,
    exp: chrono::Utc::now()
        .checked_add_signed(chrono::Duration::hours(24))
        .unwrap_or_else(Utc::now)
        .timestamp() as usize,
};

let token = jsonwebtoken::encode(
    &jsonwebtoken::Header::default(),
    &claims,
    &jsonwebtoken::EncodingKey::from_secret(secret_key.as_ref()),
)?;
```

## Dependencies
- `jsonwebtoken` (with `rust_crypto` feature)
- `sqlx` (postgres)
- `chrono` for expiry timestamps
- `uuid` for user IDs
