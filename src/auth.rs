use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
};
use jsonwebtoken::{decode, DecodingKey, Validation, Algorithm};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::debug;

pub trait GetPool {
    fn pool(&self) -> &PgPool;
}

impl GetPool for PgPool {
    fn pool(&self) -> &PgPool {
        self
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: uuid::Uuid,
    pub exp: usize,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: uuid::Uuid,
}

impl<S> FromRequestParts<S> for AuthenticatedUser
where
    S: GetPool + Send + Sync,
{
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or((StatusCode::UNAUTHORIZED, "Missing Authorization Header"))?;

        if !auth_header.starts_with("Bearer ") {
            return Err((StatusCode::UNAUTHORIZED, "Invalid token format"));
        }

        let token_str = &auth_header[7..];

        let secret_key = std::env::var("JWT_SECRET_KEY")
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "JWT secret key not configured"))?;

        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        validation.leeway = 60;

        let token_data = decode::<Claims>(
            token_str,
            &DecodingKey::from_secret(secret_key.as_ref()),
            &validation,
        )
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid or expired token"))?;

        let user_id = token_data.claims.sub;
        debug!("JWT decoded. User ID: {}", user_id);

        // Verify the user still exists in the database
        let pool = state.pool();
        let exists: Option<bool> = sqlx::query_scalar(
            r#"SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)"#,
        )
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database error during authentication",
            )
        })?;

        if !exists.unwrap_or(false) {
            return Err((
                StatusCode::UNAUTHORIZED,
                "User no longer exists",
            ));
        }

        Ok(AuthenticatedUser { user_id })
    }
}
