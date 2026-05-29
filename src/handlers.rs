use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json;
use sqlx::PgPool;

use crate::auth::{AuthenticatedUser, Claims};
use crate::extractors::ValidatedJson;
use crate::schema::{LoginResponse, LoginUser, Message, RegisterUser, User, UserResponse};

// --- Public handlers ---

pub async fn root_handler() -> Json<Message> {
    Json(Message {
        message: "hello".to_string(),
    })
}

pub async fn protected_handler(user: AuthenticatedUser) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "user_id": user.user_id.to_string(),
            "message": "You have access to the protected route."
        })),
    )
}

// --- Auth handlers ---

pub async fn register_user(
    State(pool): State<PgPool>,
    ValidatedJson(input): ValidatedJson<RegisterUser>,
) -> impl IntoResponse {
    let password_hash = match User::hash_password(&input.password) {
        Ok(h) => h,
        Err(_) => {
            return error_response("Failed to hash password".to_string());
        }
    };

    let user = match sqlx::query_as!(
        User,
        r#"
        INSERT INTO users (email, password_hash)
        VALUES ($1, $2)
        RETURNING id, email, password_hash, created_at, updated_at
        "#,
        input.email,
        password_hash
    )
    .fetch_one(&pool)
    .await
    {
        Ok(u) => u,
        Err(err) => {
            eprintln!("Database error: {}", err);
            if let Some(db_err) = err.as_database_error() {
                if db_err.code().as_deref() == Some("23505") {
                    return (StatusCode::CONFLICT, Json(Message {
                        message: "User with this email already exists".to_string(),
                    })).into_response();
                }
            }
            return error_response("Failed to create user".to_string());
        }
    };

    (StatusCode::CREATED, Json(UserResponse::from_user(&user))).into_response()
}

pub async fn login_user(
    State(pool): State<PgPool>,
    ValidatedJson(input): ValidatedJson<LoginUser>,
) -> impl IntoResponse {
    let user = match sqlx::query_as!(
        User,
        r#"SELECT id, email, password_hash, created_at, updated_at FROM users WHERE email = $1"#,
        input.email,
    )
    .fetch_optional(&pool)
    .await
    {
        Ok(u) => u,
        Err(err) => {
            eprintln!("Database error: {}", err);
            return error_response("Database error".to_string());
        }
    };

    let user = match user {
        Some(u) => u,
        None => {
            return unauthorized_response();
        }
    };

    if !bcrypt::verify(&input.password, &user.password_hash).unwrap_or(false) {
        return unauthorized_response();
    }

    let secret_key = match std::env::var("JWT_SECRET_KEY") {
        Ok(key) => key,
        Err(_) => return error_response("JWT secret key not configured".to_string()),
    };

    let expiry_minutes: i64 = std::env::var("JWT_TOKEN_EXPIRY_MINUTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24);

    let claims = Claims {
        sub: user.id,
        exp: chrono::Utc::now()
            .checked_add_signed(chrono::Duration::minutes(expiry_minutes))
            .unwrap_or_else(chrono::Utc::now)
            .timestamp() as usize,
    };

    let token = match jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(secret_key.as_ref()),
    ) {
        Ok(t) => t,
        Err(_) => return error_response("Failed to generate token".to_string()),
    };

    (StatusCode::OK, Json(LoginResponse { token, user_id: user.id })).into_response()
}

// --- Helpers ---

fn error_response(msg: String) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(Message { message: msg }),
    )
    .into_response()
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(Message {
            message: "Invalid email or password".to_string(),
        }),
    )
    .into_response()
}
