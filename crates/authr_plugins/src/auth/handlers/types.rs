use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ErrorResponse {
    pub error: String,
}

macro_rules! impl_auth_error_response {
    ($error:ty) => {
        impl uniroute::ToResponse for $error {
            type Body = uniroute::types::BoxBody;

            fn to_response(
                self,
            ) -> uniroute::HttpResponse<Self::Body> {
                uniroute::HttpResponse::build(self.status_code())
                    .json(serde_json::json!({
                        "error": self.to_string()
                    }))
            }
        }
    };
}
pub(crate) use impl_auth_error_response;
