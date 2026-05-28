mod auth;
use auth::Claims;
use sqlx;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use bcrypt::{hash, DEFAULT_COST};
use chrono::{DateTime, Utc};

use axum::{
    extract::{FromRequest, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use validator::Validate;

use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Serialize)]
struct Message {
    message: String,
}

#[derive(Debug, sqlx::FromRow)]
struct User {
    id: uuid::Uuid,
    email: String,
    password_hash: String,
    created_at: Option<DateTime<Utc>>,
    updated_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
struct UserResponse {
    id: uuid::Uuid,
    email: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Deserialize, Validate)]
struct RegisterUser {
    #[validate(email(message = "Invalid email format"))]
    email: String,

    #[validate(length(
        min = 8,
        max = 64,
        message = "Password must be between 8 and 64 characters long"
    ))]
    password: String,
}

// Custom Extractor for handling JSON validation in Axum 0.8
pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned + Validate,
    S: Send + Sync + 'static,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        // Extract the raw JSON using a reference to the state
        let Json(value) = Json::<T>::from_request(req, &state)
            .await
            .map_err(|err| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(Message { message: err.to_string() }),
                )
                    .into_response()
            })?;

        // Validate the data structure rules defined via attributes
        value.validate().map_err(|err| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(Message {
                    message: format!("Validation failed: {}", err),
                }),
            )
                .into_response()
        })?;

        Ok(ValidatedJson(value))
    }
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "my_axum_app=debug,tower_http=debug".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    // Setup database connection pool
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let pool = match PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
    {
        Ok(pool) => {
            println!("✅ Connection to the database is successful!");
            pool
        }
        Err(err) => {
            println!("❌ Failed to connect to the database: {err}");
            std::process::exit(1);
        }
    };

    // Setup and run Axum Server
    let app = Router::new()
        .route("/", get(root_handler))
        .route("/protected", get(protected_handler))
        .route("/register", post(register_user))
        .with_state(pool)
        .layer(TraceLayer::new_for_http());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();
    println!("🚀 Server running on http://127.0.0.1:3000");

    axum::serve(listener, app).await.unwrap();
}

async fn root_handler() -> Json<Message> {
    Json(Message {
        message: "hello".to_string(),
    })
}

async fn protected_handler(claims: Claims) -> Json<Claims> {
    Json(claims)
}

async fn register_user(
    State(pool): State<PgPool>,
    ValidatedJson(input): ValidatedJson<RegisterUser>,
) -> impl IntoResponse {
    // Hash the password safely
    let password_hash = match hash(input.password, DEFAULT_COST) {
        Ok(h) => h,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(Message {
                    message: "Failed to hash password".to_string(),
                }),
            )
                .into_response()
        }
    };

    // Insert user into database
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
                // Postgres UNIQUE_VIOLATION error code string
                if db_err.code().as_deref() == Some("23505") {
                    return (
                        StatusCode::CONFLICT,
                        Json(Message {
                            message: "User with this email already exists".to_string(),
                        }),
                    )
                        .into_response();
                }
            }
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(Message {
                    message: "Failed to create user".to_string(),
                }),
            )
                .into_response();
        }
    };

    // Return successfully registered user info
    (
        StatusCode::CREATED,
        Json(UserResponse {
            id: user.id,
            email: user.email,
            created_at: user.created_at.unwrap_or_else(Utc::now),
            updated_at: user.updated_at.unwrap_or_else(Utc::now),
        }),
    )
        .into_response()
}