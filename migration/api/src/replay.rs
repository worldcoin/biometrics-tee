use std::{
    error::Error,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use attested_request::{
    RejectReason,
    replay::ReplayGuard,
    token::BoxFuture,
    verify::{DEFAULT_MAX_AGE, DEFAULT_MAX_FUTURE_SKEW},
};
use aws_sdk_dynamodb::{Client, operation::put_item::PutItemError, types::AttributeValue};
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use di_migration_storage::schema::attributes;

use crate::error::ApiError;

pub const REQUEST_BINDING: &str = "x-attested-request-binding";

pub async fn prevent_replay(
    State(guard): State<Arc<dyn ReplayGuard>>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let mut bindings = request.headers().get_all(REQUEST_BINDING).iter();
    let binding = bindings.next().and_then(|value| value.to_str().ok());
    let Some(binding) = binding.filter(|value| {
        bindings.next().is_none() && STANDARD.decode_slice(value, &mut [0; 32]) == Ok(32)
    }) else {
        return Err(ApiError::attestation(RejectReason::HeadersMissing));
    };
    match guard
        .claim(binding, DEFAULT_MAX_AGE + DEFAULT_MAX_FUTURE_SKEW)
        .await
    {
        Ok(true) => Ok(next.run(request).await),
        Ok(false) => Err(ApiError::attestation(RejectReason::Replayed)),
        Err(_) => Err(ApiError::attestation(RejectReason::NonceStoreUnavailable)),
    }
}

pub struct DynamoReplayGuard {
    pub client: Client,
    pub table_name: String,
}

impl ReplayGuard for DynamoReplayGuard {
    fn claim<'a>(
        &'a self,
        binding: &'a str,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<bool, Box<dyn Error + Send + Sync>>> {
        Box::pin(async move {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
            let expires_at = (now + ttl).as_secs() + 1;
            let put = self
                .client
                .put_item()
                .table_name(&self.table_name)
                .item(
                    attributes::ID,
                    AttributeValue::S(format!("replay#{binding}")),
                )
                .item(attributes::TTL, AttributeValue::N(expires_at.to_string()))
                .condition_expression("attribute_not_exists(#id) OR #ttl < :now")
                .expression_attribute_names("#id", attributes::ID)
                .expression_attribute_names("#ttl", attributes::TTL)
                .expression_attribute_values(":now", AttributeValue::N(now.as_secs().to_string()));
            match tokio::time::timeout(Duration::from_secs(3), put.send()).await? {
                Ok(_) => Ok(true),
                Err(error)
                    if matches!(
                        error.as_service_error(),
                        Some(PutItemError::ConditionalCheckFailedException(_))
                    ) =>
                {
                    Ok(false)
                }
                Err(error) => Err(error.into()),
            }
        })
    }
}
