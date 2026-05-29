use axum::{
    extract::{FromRequest, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::de::DeserializeOwned;
use validator::Validate;

use crate::schema::Message;

/// Custom extractor that deserializes JSON and validates it.
/// Returns 400 on deserialization errors, 422 on validation failures.
pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned + Validate,
    S: Send + Sync + 'static,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state).await.map_err(|err| {
            (
                StatusCode::BAD_REQUEST,
                Json(Message {
                    message: err.to_string(),
                }),
            )
                .into_response()
        })?;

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
