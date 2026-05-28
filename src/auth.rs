use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
};
use jsonwebtoken::{decode, DecodingKey, Validation, Algorithm};
use serde::{Deserialize, Serialize};
use tracing::debug;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: uuid::Uuid,
    pub exp: usize,
}

impl<S> FromRequestParts<S> for Claims
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or((StatusCode::UNAUTHORIZED, "Missing Authorization Header"))?;

        if !auth_header.starts_with("Bearer ") {
            return Err((StatusCode::UNAUTHORIZED, "Invalid token format"));
        }

        let token = &auth_header[7..];

        let secret_key = std::env::var("JWT_SECRET_KEY")
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "JWT secret key not configured"))?;

        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        validation.leeway = 60;

        let token_data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(secret_key.as_ref()),
            &validation,
        )
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid or expired token"))?;

        debug!("Successfully authenticated user. Claims: {:?}", token_data.claims);

        const ADMIN_ID: Uuid = uuid::uuid!("a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d");

        match token_data.claims.sub {
            ADMIN_ID => {
                tracing::info!("Admin access granted.");
                Ok(token_data.claims)
            }
            _ => {
                tracing::warn!("Access denied: User is not an admin.");
                Err((StatusCode::FORBIDDEN, "Access denied: Admin privileges required"))
            }
        }
    }
}