## Auth::Email - `handlers/auth/email.rs`

`sign_in_email`

- `sign_in_email_authenticates_valid_credentials` — Valid email and password create a session.
- `sign_in_email_normalizes_email` — Trims and lowercases the submitted email.
- `sign_in_email_rejects_when_email_password_auth_disabled` — Returns `FeatureDisabled`.
- `sign_in_email_rejects_invalid_request_origin` — Rejects requests without a valid origin.
- `sign_in_email_rejects_disallowed_callback_url` — Rejects an invalid callback URL.
- `sign_in_email_rejects_invalid_email` — Rejects invalid email syntax.
- `sign_in_email_rejects_invalid_password` — Rejects a password that violates configured password policy.
- `sign_in_email_returns_invalid_credentials_for_unknown_user` — Does not reveal whether the account exists.
- `sign_in_email_performs_dummy_hash_for_unknown_user` — Exercises the dummy password-hashing path.
- `sign_in_email_returns_invalid_credentials_without_credential_account` — Does not reveal that the user lacks a credential account.
- `sign_in_email_performs_dummy_hash_without_credential_account` — Exercises the dummy hashing path.
- `sign_in_email_returns_invalid_credentials_without_password_hash` — Handles a credential account with no password hash.
- `sign_in_email_performs_dummy_hash_without_password_hash` — Exercises dummy hashing in this case too.
- `sign_in_email_rejects_incorrect_password` — Returns `InvalidCredentials` for a password mismatch.
- `sign_in_email_returns_password_verification_error` — Handles an Argon2 verification operation error.
- `sign_in_email_rejects_unverified_email_when_verification_required` — Returns `EmailNotVerified` when verification is required.
- `sign_in_email_requires_sender_when_resending_verification` — Returns `EmailVerificationSenderMissing` when `send_on_sign_in` is enabled without a sender.
- `sign_in_email_sends_verification_when_configured` — Creates a verification and sends an email when an unverified user attempts sign-in.
- `sign_in_email_removes_verification_when_delivery_fails` — Cleans up the verification record after failed delivery.
- `sign_in_email_returns_delivery_error_when_verification_email_fails` — Returns `VerificationEmailDeliveryFailed`.
- `sign_in_email_does_not_create_session_for_unverified_user` — Does not create a session when verification is required.
- `sign_in_email_creates_session_for_verified_user` — Successfully authenticates a verified user.
- `sign_in_email_creates_session_when_verification_not_required` — Does not enforce verification when the configuration doesn't require it.
- `sign_in_email_uses_remember_me_default` — Omitted `rememberMe` defaults to true.
- `sign_in_email_uses_requested_session_lifetime` — Honors the supplied `rememberMe` value.
- `sign_in_email_returns_session_cookie_and_token` — Verifies the response token and cookie.
- `sign_in_email_records_request_metadata` — Stores IP address and user agent.
- `sign_in_email_propagates_database_errors` — Propagates persistence failures.

## Auth::Social - `handlers/auth/social.rs`

`sign_in_social`

- `sign_in_social_returns_authorization_url_without_redirect` — Returns the provider URL in JSON when `disableRedirect` is true.
- `sign_in_social_redirects_to_provider` — Returns a redirect to the provider when redirection is enabled.
- `sign_in_social_stores_oauth_transaction` — Stores state, provider ID, PKCE verifier, callback URL, and browser-binding hash.
- `sign_in_social_creates_browser_binding_cookie` — Sets the OAuth binding cookie.
- `sign_in_social_uses_custom_scopes` — Passes requested scopes to the provider.
- `sign_in_social_uses_default_scopes` — Uses provider defaults when no custom scopes are provided.
- `sign_in_social_rejects_invalid_request_origin` — Rejects a missing or invalid request origin.
- `sign_in_social_rejects_disallowed_callback_url` — Rejects a disallowed application callback.
- `sign_in_social_rejects_unknown_provider` — Returns `ProviderNotFound`.
- `sign_in_social_rejects_missing_provider_client` — Returns `ProviderClientMissing`.
- `sign_in_social_returns_error_when_authorization_url_fails` — Handles provider authorization URL generation errors.
- `sign_in_social_returns_error_when_transaction_persistence_fails` — Handles database failures when storing the OAuth transaction.

`callback`

- `callback_rejects_missing_state` — Returns `InvalidCallbackUrl` when state is missing.
- `callback_rejects_invalid_request_origin` — Rejects requests without a valid origin.
- `callback_rejects_invalid_provider_callback_url` — Handles an invalid provider callback URL.
- `callback_rejects_unknown_oauth_transaction` — Rejects an unknown state.
- `callback_identifies_sign_in_flow` — Dispatches a sign-in transaction to the sign-in callback handler.
- `callback_identifies_account_link_flow` — Dispatches a linking transaction to the account-link callback handler.
- `callback_reads_browser_binding_cookie` — Passes the corresponding state-specific cookie to the selected flow.
- `callback_handles_missing_browser_binding_cookie` — Exercises the missing-cookie path in the selected callback handler.

`handle_oauth_callback` *(tested through `callback`)*

- `oauth_callback_rejects_missing_transaction` — Rejects an unknown transaction.
- `oauth_callback_rejects_expired_transaction` — Rejects an expired transaction.
- `oauth_callback_rejects_malformed_transaction` — Rejects invalid serialized transaction data.
- `oauth_callback_rejects_provider_mismatch` — Rejects a transaction belonging to a different provider.
- `oauth_callback_rejects_missing_browser_binding` — Rejects a missing binding token.
- `oauth_callback_rejects_invalid_browser_binding` — Rejects a token whose hash doesn't match the transaction.
- `oauth_callback_consumes_transaction` — Ensures the transaction is consumed before continuing.
- `oauth_callback_rejects_already_consumed_transaction` — Rejects a transaction that can no longer be consumed.
- `oauth_callback_rejects_expired_consumed_transaction` — Rejects a transaction that expires before consumption completes.
- `oauth_callback_returns_provider_error` — Returns a bad-request response containing the provider error and description.
- `oauth_callback_removes_binding_cookie_on_provider_error` — Clears the OAuth binding cookie.
- `oauth_callback_rejects_missing_authorization_code` — Rejects a callback without a code.
- `oauth_callback_rejects_missing_provider_client` — Returns `ProviderClientMissing`.
- `oauth_callback_handles_token_exchange_failure` — Returns the expected `token_exchange_failed` response and clears the binding cookie.
- `oauth_callback_handles_provider_user_info_failure` — Returns the expected `user_info_failed` response and clears the binding cookie.
- `oauth_callback_signs_in_existing_provider_account` — Uses the existing provider account and its associated user.
- `oauth_callback_rejects_existing_account_without_user` — Returns the `user_not_found` error.
- `oauth_callback_updates_existing_account_tokens_when_enabled` — Updates stored provider tokens when `update_account_on_sign_in` is enabled.
- `oauth_callback_preserves_existing_account_tokens_when_update_disabled` — Does not update tokens when the setting is disabled.
- `oauth_callback_rejects_provider_user_without_email` — Returns `email_not_found`.
- `oauth_callback_rejects_unverified_provider_email` — Returns `email_not_verified`.
- `oauth_callback_rejects_invalid_provider_email` — Returns `invalid_email`.
- `oauth_callback_implicitly_links_trusted_provider_to_existing_user` — Links to an existing user when implicit linking is allowed.
- `oauth_callback_requires_explicit_link_for_untrusted_provider` — Returns `account_linking_required` when implicit linking is disallowed.
- `oauth_callback_requires_local_email_verification_when_configured` — Rejects implicit linking to a local user whose email isn't verified when required.
- `oauth_callback_creates_user_for_new_provider_email` — Creates a user and social account for a new verified email.
- `oauth_callback_uses_provider_name_and_image` — Copies the provider's profile name and image to the new user.
- `oauth_callback_creates_session_after_successful_sign_in` — Creates a session after successful OAuth authentication.
- `oauth_callback_sets_session_cookie` — Sets the session cookie.
- `oauth_callback_removes_binding_cookie_after_success` — Clears the OAuth binding cookie after successful authentication.
- `oauth_callback_redirects_to_transaction_callback_url` — Redirects when the transaction includes a callback URL.
- `oauth_callback_returns_json_without_callback_url` — Returns the expected JSON response when no callback URL exists.
- `oauth_callback_propagates_database_errors` — Handles database failures during account resolution or session creation.

`handle_account_link_callback` *(tested through `callback`)*

- `account_link_callback_rejects_disabled_account_linking` — Returns `FeatureDisabled`.
- `account_link_callback_rejects_missing_state` — Rejects missing state.
- `account_link_callback_rejects_unknown_transaction` — Rejects an unknown transaction.
- `account_link_callback_rejects_expired_transaction` — Returns `AccountLinkTransactionExpired`.
- `account_link_callback_rejects_malformed_transaction` — Returns `InvalidAccountLinkTransaction`.
- `account_link_callback_rejects_provider_mismatch` — Rejects a transaction for another provider.
- `account_link_callback_rejects_sign_in_transaction` — Rejects a transaction that doesn't contain linking information.
- `account_link_callback_rejects_missing_browser_binding` — Rejects missing browser binding.
- `account_link_callback_rejects_invalid_browser_binding` — Rejects an incorrect binding token.
- `account_link_callback_consumes_transaction` — Consumes the transaction.
- `account_link_callback_rejects_expired_consumed_transaction` — Rejects expiration detected during consumption.
- `account_link_callback_handles_provider_error_with_redirect` — Redirects to the saved callback URL and appends the provider error and description.
- `account_link_callback_handles_provider_error_without_redirect` — Returns a bad-request JSON response.
- `account_link_callback_removes_binding_cookie_on_provider_error` — Clears the binding cookie.
- `account_link_callback_rejects_missing_authorization_code` — Rejects a missing code.
- `account_link_callback_rejects_invalid_or_expired_link_session` — Rejects an invalid linking session.
- `account_link_callback_rejects_missing_user` — Returns `UserNotFound`.
- `account_link_callback_uses_oidc_exchange_when_transaction_has_nonce` — Uses the OIDC client and validates the nonce through the exchange.
- `account_link_callback_uses_oauth_exchange_without_nonce` — Uses the OAuth client and retrieves the provider profile.
- `account_link_callback_rejects_missing_provider_client` — Returns `ProviderClientMissing`.
- `account_link_callback_rejects_empty_provider_user_id` — Returns `InvalidProviderIdentity`.
- `account_link_callback_rejects_email_mismatch_when_different_emails_disallowed` — Returns `AccountEmailMismatch`.
- `account_link_callback_allows_different_emails_when_configured` — Allows linking when the configuration permits it.
- `account_link_callback_creates_new_account` — Persists a new social account.
- `account_link_callback_updates_existing_account_for_same_user` — Updates an existing account belonging to the authenticated user.
- `account_link_callback_rejects_account_linked_to_another_user` — Returns `AccountAlreadyLinked`.
- `account_link_callback_updates_user_profile_when_enabled` — Copies provider name and image for a newly linked account when configured.
- `account_link_callback_does_not_update_user_profile_when_disabled` — Preserves the existing profile when disabled.
- `account_link_callback_redirects_after_successful_link` — Redirects and clears the binding cookie when a callback URL exists.
- `account_link_callback_returns_account_details_without_redirect` — Returns account details when no callback URL exists.
- `account_link_callback_propagates_database_errors` — Handles persistence failures.

`identify_oauth_callback`

- `identify_oauth_callback_returns_sign_in_for_sign_in_transaction` — Returns `OAuthCallbackFlow::SignIn` when the transaction has no link information.
- `identify_oauth_callback_returns_link_account_for_link_transaction` — Returns `OAuthCallbackFlow::LinkAccount` when link information exists.
- `identify_oauth_callback_rejects_unknown_state` — Returns `InvalidVerificationToken`.
- `identify_oauth_callback_rejects_malformed_transaction` — Rejects invalid transaction JSON.
- `identify_oauth_callback_rejects_expired_transaction` — Rejects expired transactions.
- `identify_oauth_callback_propagates_database_errors` — Propagates lookup errors.

**Note:** The two callback implementation helpers are private. Test them through the public `callback` endpoint rather than exposing them solely to make tests possible.

## Auth::SignOut - `handlers/auth/sign_out.rs`

`sign_out`

- `sign_out_consumes_current_session` — Consumes the session identified by the request cookie.
- `sign_out_clears_session_cookie` — Always sets the removal session cookie.
- `sign_out_succeeds_without_session_cookie` — Returns success when no session token is present.
- `sign_out_succeeds_when_session_not_found` — Returns success when the token has no matching session.
- `sign_out_succeeds_when_session_consumption_fails` — Treats consumption errors as no active session and still completes sign-out.
- `sign_out_rejects_invalid_request_origin` — Rejects requests without a valid origin.
- `sign_out_rejects_disallowed_callback_url` — Rejects a disallowed callback URL.
- `sign_out_rejects_malformed_resolved_callback_url` — Returns `InvalidCallbackUrl` when the resolved URL cannot be parsed.
- `sign_out_does_not_create_provider_logout_url_without_session` — Skips provider logout when there is no consumed session.
- `sign_out_returns_provider_logout_url_without_redirect` — Returns the provider logout URL with `redirect: false` when `disableRedirect` is true.
- `sign_out_redirects_to_provider_logout_url` — Adds the `Location` header when redirection is enabled.
- `sign_out_passes_state_to_provider_logout` — Passes the supplied state to the provider logout flow.
- `sign_out_returns_success_without_provider_logout_url` — Returns `url: null` and `redirect: null` when no provider logout URL is available.
- `sign_out_returns_success_when_provider_logout_cannot_be_created` — Handles the optional provider-logout result without failing sign-out.

## Account::Info - `handlers/account/info.rs`

`list_accounts`

- `list_accounts_returns_accounts_for_authenticated_user` — Lists accounts belonging to the authenticated user.
- `list_accounts_returns_empty_list_when_no_accounts_exist` — Returns an empty list.
- `list_accounts_maps_account_fields` — Maps identifiers, provider IDs, timestamps, and user IDs correctly.
- `list_accounts_parses_scopes` — Converts stored scope strings into response scope arrays.
- `list_accounts_returns_null_scopes_when_absent` — Preserves absent scopes as `null`.
- `list_accounts_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `list_accounts_propagates_database_errors` — Propagates account lookup errors.

`account_info`

- `account_info_returns_provider_user_information` — Returns the provider ID, name, email, image, and verification state.
- `account_info_rejects_account_not_found` — Returns `AccountNotFound` for an unknown account.
- `account_info_rejects_account_owned_by_another_user` — Prevents cross-user account information access.
- `account_info_refreshes_expiring_access_token` — Refreshes the token when `needs_token_refresh` is true.
- `account_info_does_not_refresh_valid_access_token` — Avoids an unnecessary refresh.
- `account_info_rejects_missing_access_token` — Returns `InvalidProviderIdentity`.
- `account_info_rejects_missing_provider_client` — Returns `ProviderClientMissing`.
- `account_info_returns_oauth_error_when_profile_lookup_fails` — Maps provider profile errors to `OAuthOperationFailed`.
- `account_info_propagates_database_errors` — Propagates database failures.

## Account::Token - `handlers/account/token.rs`

`get_access_token`

- `get_access_token_returns_existing_tokens` — Returns access token, expiry, ID token, and scopes.
- `get_access_token_returns_null_optional_values` — Handles absent tokens, expiry, ID token, and scopes.
- `get_access_token_rejects_unknown_account` — Returns `AccountNotFound`.
- `get_access_token_rejects_account_owned_by_another_user` — Prevents cross-user token access.
- `get_access_token_refreshes_expiring_token` — Refreshes when required.
- `get_access_token_does_not_refresh_valid_token` — Doesn't refresh a valid token.
- `get_access_token_returns_refreshed_token` — Returns the updated account token data.
- `get_access_token_propagates_refresh_errors` — Handles refresh failures.

`refresh_token`

- `refresh_token_refreshes_account_tokens` — Forces the refresh path even when the existing access token is not near expiry.
- `refresh_token_rejects_unknown_account` — Returns `AccountNotFound`.
- `refresh_token_rejects_account_owned_by_another_user` — Prevents cross-user token refresh.
- `refresh_token_rejects_missing_access_token_after_refresh` — Returns `InvalidProviderIdentity` if refresh produces no access token.
- `refresh_token_returns_refreshed_access_token` — Returns the refreshed access token.
- `refresh_token_returns_refresh_token_and_expiry` — Maps optional refresh token and expiry.
- `refresh_token_parses_scopes` — Converts stored scopes to the response array.
- `refresh_token_returns_null_scopes_when_absent` — Preserves missing scopes.
- `refresh_token_propagates_refresh_errors` — Handles refresh failures.

## Account::Linking - `handlers/account/linking.rs`

`link_social_account`

- `link_social_account_returns_authorization_url_without_redirect` — Returns the authorization URL when `disableRedirect` is true.
- `link_social_account_redirects_to_provider` — Redirects to the authorization URL otherwise.
- `link_social_account_rejects_disabled_account_linking` — Returns `FeatureDisabled`.
- `link_social_account_validates_current_link_session` — Rejects an invalid, expired, or stale linking session.
- `link_social_account_rejects_invalid_request_origin` — Rejects missing or invalid origin.
- `link_social_account_rejects_disallowed_callback_url` — Rejects a disallowed application callback URL.
- `link_social_account_rejects_unknown_provider` — Returns `ProviderNotFound`.
- `link_social_account_rejects_missing_oauth_client` — Returns `ProviderClientMissing`.
- `link_social_account_rejects_missing_oidc_client` — Returns `ProviderClientMissing` when the provider requires OIDC.
- `link_social_account_uses_custom_scopes` — Passes custom scopes to the provider.
- `link_social_account_uses_oidc_nonce_for_oidc_provider` — Creates a nonce and uses the OIDC authorization flow.
- `link_social_account_stores_link_transaction` — Stores the provider, PKCE verifier, callback URL, nonce, user ID, session ID, and binding hash.
- `link_social_account_sets_browser_binding_cookie` — Sets the state-specific OAuth binding cookie.
- `link_social_account_propagates_authorization_url_errors` — Maps provider authorization URL failures.
- `link_social_account_propagates_transaction_persistence_errors` — Handles verification persistence errors.

`unlink_account`

- `unlink_account_deletes_owned_account` — Deletes an account belonging to the authenticated user.
- `unlink_account_returns_success_when_deleted` — Returns `success: true` when deletion succeeds.
- `unlink_account_returns_false_when_delete_fails` — Returns `success: false` when the database reports no deletion.
- `unlink_account_rejects_unknown_account` — Returns `AccountNotFound`.
- `unlink_account_rejects_account_owned_by_another_user` — Prevents unlinking another user's account.
- `unlink_account_rejects_unlinking_last_account_by_default` — Returns `CannotUnlinkLastAccount` when only one account exists and unlinking all is disabled.
- `unlink_account_allows_unlinking_last_account_when_configured` — Allows deletion of the last account when `allow_unlinking_all` is enabled.
- `unlink_account_allows_unlinking_when_multiple_accounts_exist` — Allows deletion when at least two accounts exist.
- `unlink_account_propagates_database_errors` — Handles lookup and deletion failures.

## Email::Change - `handlers/email/change.rs`

`change_email`

- `change_email_rejects_disabled_feature` — Returns `FeatureDisabled`.
- `change_email_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `change_email_rejects_invalid_request_origin` — Rejects missing or invalid origin.
- `change_email_rejects_disallowed_callback_url` — Rejects an invalid callback URL.
- `change_email_rejects_missing_current_session` — Returns `InvalidCredentials`.
- `change_email_rejects_expired_current_session` — Rejects an expired session.
- `change_email_rejects_session_owned_by_another_user` — Rejects a mismatched session owner.
- `change_email_rejects_stale_session` — Returns `SessionNotFresh` when freshness is required.
- `change_email_normalizes_new_email` — Trims and lowercases the requested email.
- `change_email_rejects_invalid_new_email` — Returns `InvalidEmail`.
- `change_email_rejects_unchanged_email` — Returns `EmailUnchanged`.
- `change_email_requires_sender_for_verified_user` — Returns `ChangeEmailSenderMissing` when a verified user's confirmation flow is unavailable.
- `change_email_requires_verification_sender_for_unverified_user` — Returns `EmailVerificationSenderMissing` when no permitted flow exists.
- `change_email_returns_generic_success_when_new_email_already_exists` — Does not reveal that the requested address is taken.
- `change_email_updates_unverified_user_without_verification` — Immediately updates the email when configured.
- `change_email_sends_verification_after_immediate_update_when_available` — Also sends a verification email when the verification sender is available.
- `change_email_returns_updated_user_for_immediate_change` — Returns the updated user and `"Email updated"`.
- `change_email_sends_verification_to_new_address` — Sends verification to the new address for the unverified-user flow.
- `change_email_stores_email_change_verification_payload` — Stores request type, user ID, current email, and new email.
- `change_email_sends_confirmation_to_current_address_for_verified_user` — Uses the email-change sender for the current-address confirmation.
- `change_email_creates_confirmation_verification_for_verified_user` — Stores the confirmation request with the correct request type.
- `change_email_returns_verification_sent_response` — Returns success without exposing the updated user while verification is pending.
- `change_email_removes_verification_when_delivery_fails` — Deletes the verification after a failed email send.
- `change_email_returns_delivery_error_when_email_fails` — Returns `VerificationEmailDeliveryFailed`.
- `change_email_propagates_database_errors` — Handles session, user, verification, and update failures.

## Email::Verification - `handlers/email/verification.rs`

`send_verification_email`

- `send_verification_email_sends_email_for_unverified_user` — Creates a verification and sends the email.
- `send_verification_email_normalizes_email` — Trims and lowercases the supplied email.
- `send_verification_email_rejects_disabled_feature` — Returns `FeatureDisabled`.
- `send_verification_email_requires_sender` — Returns `EmailVerificationSenderMissing` when no sender is configured.
- `send_verification_email_rejects_invalid_request_origin` — Rejects an invalid request origin.
- `send_verification_email_rejects_disallowed_callback_url` — Rejects a disallowed callback URL.
- `send_verification_email_rejects_invalid_email` — Returns `InvalidEmail`.
- `send_verification_email_returns_generic_success_for_unknown_email` — Returns success without revealing that the user doesn't exist.
- `send_verification_email_returns_generic_success_for_verified_user` — Does not send another verification email for an already verified user.
- `send_verification_email_stores_verification_with_expiration` — Stores the correct identifier, user ID, and expiry.
- `send_verification_email_builds_callback_url` — Includes the configured base path, token, and callback URL.
- `send_verification_email_removes_verification_when_delivery_fails` — Deletes the verification after a failed send.
- `send_verification_email_returns_delivery_error` — Returns `VerificationEmailDeliveryFailed`.
- `send_verification_email_propagates_database_errors` — Handles user lookup and verification persistence errors.

`verify_email`

- `verify_email_verifies_unverified_user` — Marks the user's email as verified.
- `verify_email_rejects_disabled_feature` — Returns `FeatureDisabled`.
- `verify_email_rejects_invalid_request_origin` — Rejects missing or invalid origin.
- `verify_email_rejects_disallowed_callback_url` — Rejects an invalid callback URL.
- `verify_email_rejects_unknown_token` — Returns `InvalidVerificationToken` without a callback URL.
- `verify_email_rejects_expired_token` — Returns `VerificationExpired` without a callback URL.
- `verify_email_consumes_verification` — Ensures the verification token is consumed.
- `verify_email_rejects_missing_user` — Returns `UserNotFound` when the verification references a missing user.
- `verify_email_does_not_update_already_verified_user` — Leaves an already verified user unchanged.
- `verify_email_updates_user_once` — Updates an unverified user's verification status.
- `verify_email_redirects_invalid_token_with_error_code` — Appends `error=INVALID_TOKEN` to the callback URL.
- `verify_email_redirects_expired_token_with_error_code` — Appends `error=TOKEN_EXPIRED`.
- `verify_email_redirects_missing_user_with_error_code` — Appends `error=USER_NOT_FOUND`.
- `verify_email_returns_error_without_callback_url` — Returns the corresponding server error when no callback URL is supplied.
- `verify_email_handles_existing_email_change_verification` — Recognizes a serialized email-change payload rather than treating it as a user ID.
- `verify_email_rejects_email_change_for_missing_user` — Returns `UserNotFound` for a missing email-change user.
- `verify_email_rejects_email_change_when_current_email_changed` — Rejects a stale email-change request.
- `verify_email_handles_confirmation_at_current_address` — Creates a second verification for the new address after the current address is confirmed.
- `verify_email_requires_sender_for_confirmation_flow` — Returns `EmailVerificationSenderMissing` when the second-stage verification sender is absent.
- `verify_email_sends_second_stage_verification_to_new_address` — Sends the verification email to the new address.
- `verify_email_removes_second_stage_verification_when_delivery_fails` — Cleans up the second-stage verification after delivery failure.
- `verify_email_rejects_unknown_email_change_request_type` — Rejects a payload with an unsupported request type.
- `verify_email_rejects_email_change_when_new_address_is_taken` — Returns `UserAlreadyExists`.
- `verify_email_updates_email_after_second_stage_verification` — Updates the user's email after the new address is verified.
- `verify_email_does_not_create_session_for_email_change` — Does not automatically sign in the user after an email-change verification.
- `verify_email_creates_session_when_auto_sign_in_enabled` — Creates a session after ordinary email verification when configured.
- `verify_email_reuses_valid_session_for_same_user` — Reuses an existing valid session belonging to the user.
- `verify_email_creates_session_when_existing_session_belongs_to_another_user` — Creates a new session instead of reusing another user's session.
- `verify_email_creates_session_when_existing_session_is_expired` — Creates a new session when the existing one has expired.
- `verify_email_creates_session_when_no_session_cookie_exists` — Creates a session when the request has no session cookie.
- `verify_email_does_not_create_session_when_auto_sign_in_disabled` — Leaves the user signed out.
- `verify_email_sets_session_cookie_when_session_created` — Sets the session cookie for the new or reused session.
- `verify_email_redirects_after_successful_verification` — Returns a redirect when a callback URL exists.
- `verify_email_returns_user_when_no_callback_url` — Returns the JSON success response when no callback URL exists.
- `verify_email_propagates_database_errors` — Handles verification, user, and session persistence failures.

## Password::Credentials - `handlers/password/credentials.rs`

`verify_password`

- `verify_password_accepts_correct_password` — Returns success for a valid password.
- `verify_password_rejects_disabled_email_password_auth` — Returns `FeatureDisabled`.
- `verify_password_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `verify_password_rejects_missing_credential_account` — Returns `InvalidCredentials`.
- `verify_password_rejects_missing_password_hash` — Returns `InvalidCredentials` when the account has no password hash.
- `verify_password_rejects_incorrect_password` — Returns `InvalidPassword`.
- `verify_password_returns_verification_operation_error` — Returns `PasswordVerificationFailed` for an Argon2 verification error.
- `verify_password_propagates_database_errors` — Handles account lookup failures.

`change_password`

- `change_password_updates_password` — Changes the password after validating the current password.
- `change_password_rejects_disabled_email_password_auth` — Returns `FeatureDisabled`.
- `change_password_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `change_password_rejects_invalid_new_password` — Returns `InvalidPassword` when the new password fails policy.
- `change_password_rejects_missing_credential_account` — Returns `CredentialAccountNotFound`.
- `change_password_rejects_missing_existing_password_hash` — Returns `CredentialAccountNotFound`.
- `change_password_rejects_incorrect_current_password` — Returns `InvalidPassword`.
- `change_password_returns_verification_operation_error` — Handles an Argon2 verification failure.
- `change_password_stores_hashed_new_password` — Verifies the stored password is a hash and not plaintext.
- `change_password_preserves_other_account_fields` — Ensures unrelated account data isn't lost during the update.
- `change_password_does_not_revoke_sessions_by_default` — Preserves other sessions when `revokeOtherSessions` is false or omitted.
- `change_password_revokes_other_sessions_when_requested` — Deletes other sessions while preserving the current session ID.
- `change_password_returns_error_when_account_update_returns_none` — Returns `CredentialAccountNotFound`.
- `change_password_propagates_database_errors` — Handles account update and session deletion errors.

`set_password`

- `set_password_creates_credential_account` — Creates a credential account when none exists.
- `set_password_updates_existing_account_without_password` — Adds a password to an existing credential account.
- `set_password_rejects_disabled_email_password_auth` — Returns `FeatureDisabled`.
- `set_password_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `set_password_rejects_invalid_new_password` — Returns `InvalidPassword`.
- `set_password_rejects_when_password_already_set` — Returns `PasswordAlreadySet`.
- `set_password_stores_hashed_password` — Verifies the password is hashed before persistence.
- `set_password_preserves_existing_account_fields` — Preserves provider account fields when adding a password.
- `set_password_returns_error_when_account_update_returns_none` — Returns `CredentialAccountNotFound`.
- `set_password_propagates_database_errors` — Handles account lookup, creation, and update failures.

## Password::Reset - `handlers/password/reset.rs`

`request_password_reset`

- `request_password_reset_creates_verification_and_sends_email` — Creates a reset token and sends a reset email.
- `request_password_reset_normalizes_email` — Trims and lowercases the submitted email.
- `request_password_reset_rejects_disabled_email_password_auth` — Returns `FeatureDisabled`.
- `request_password_reset_rejects_disabled_password_reset` — Returns `FeatureDisabled`.
- `request_password_reset_requires_sender` — Returns `PasswordResetSenderMissing` when no sender is configured.
- `request_password_reset_rejects_invalid_email` — Returns `InvalidEmail`.
- `request_password_reset_rejects_invalid_request_origin` — Rejects missing or invalid origin.
- `request_password_reset_rejects_disallowed_redirect_url` — Rejects an invalid redirect URL.
- `request_password_reset_returns_generic_success_for_unknown_email` — Doesn't reveal whether an email exists.
- `request_password_reset_performs_dummy_verification_lookup` — Exercises the dummy lookup for unknown users.
- `request_password_reset_stores_verification_with_expiration` — Persists the correct identifier, user ID, and expiry.
- `request_password_reset_builds_reset_url` — Includes the token and optional frontend redirect URL.
- `request_password_reset_removes_verification_when_delivery_fails` — Cleans up the verification after failed delivery.
- `request_password_reset_returns_delivery_error` — Returns `PasswordResetDeliveryFailed`.
- `request_password_reset_returns_generic_success_for_existing_email` — Uses the same outward-facing message as the unknown-email case.
- `request_password_reset_propagates_database_errors` — Handles lookup and verification persistence failures.

`reset_password_callback`

- `reset_password_callback_redirects_with_valid_token` — Appends the token to the validated callback URL.
- `reset_password_callback_redirects_with_invalid_token` — Appends `error=INVALID_TOKEN` for a missing token.
- `reset_password_callback_redirects_with_expired_token` — Treats expired tokens as invalid.
- `reset_password_callback_rejects_invalid_request_origin` — Rejects requests without a valid origin.
- `reset_password_callback_rejects_disallowed_callback_url` — Rejects a callback URL that isn't allowed.
- `reset_password_callback_rejects_invalid_resolved_callback_url` — Returns `InvalidCallbackUrl` when parsing fails.
- `reset_password_callback_propagates_database_errors` — Handles verification lookup errors.

`reset_password`

- `reset_password_updates_password_with_body_token` — Uses the token supplied in the request body.
- `reset_password_updates_password_with_query_token` — Uses the query token when no body token is provided.
- `reset_password_prefers_body_token_over_query_token` — Uses the body token when both are present.
- `reset_password_rejects_missing_token` — Returns `InvalidResetToken`.
- `reset_password_rejects_disabled_email_password_auth` — Returns `FeatureDisabled`.
- `reset_password_rejects_disabled_password_reset` — Returns `FeatureDisabled`.
- `reset_password_rejects_invalid_new_password` — Returns `InvalidPassword`.
- `reset_password_rejects_unknown_token` — Returns `InvalidVerificationToken`.
- `reset_password_rejects_expired_token` — Returns `InvalidVerificationToken`.
- `reset_password_rejects_missing_user` — Returns `UserNotFound`.
- `reset_password_rejects_missing_credential_account` — Returns `CredentialAccountNotFound`.
- `reset_password_hashes_new_password` — Persists a hash rather than plaintext.
- `reset_password_consumes_verification` — Ensures the reset token is consumed before the password update.
- `reset_password_rejects_token_that_expires_during_consumption` — Rejects an expired consumed verification.
- `reset_password_rejects_token_that_cannot_be_consumed` — Rejects when consumption returns `None`.
- `reset_password_updates_credential_account` — Persists the new password hash.
- `reset_password_revokes_sessions_when_configured` — Deletes all user sessions when `revoke_sessions` is true.
- `reset_password_preserves_sessions_when_revocation_disabled` — Does not delete sessions when disabled.
- `reset_password_returns_error_when_account_update_returns_none` — Returns `CredentialAccountNotFound`.
- `reset_password_propagates_database_errors` — Handles user, account, verification, and session persistence failures.

## Session::Info - `handlers/session/info.rs`

`get_session`

- `get_session_returns_null_without_session_cookie` — Returns JSON `null` when the request has no session token.
- `get_session_returns_null_for_unknown_session` — Returns `null` and clears the cookie when no session matches.
- `get_session_returns_null_for_expired_session` — Deletes the expired session and clears the cookie.
- `get_session_returns_null_when_refresh_returns_none` — Clears the cookie when the session refresh helper cannot return a session.
- `get_session_refreshes_session_when_required` — Exercises the configured refresh path.
- `get_session_does_not_refresh_when_not_required` — Exercises the no-refresh path.
- `get_session_returns_current_user_and_session` — Returns the session and associated user.
- `get_session_returns_null_when_user_is_missing` — Deletes the session and clears the cookie if the user no longer exists.
- `get_session_clears_cookie_when_session_is_invalid` — Verifies cookie removal for invalid-session paths.
- `get_session_returns_session_metadata` — Includes expiry, creation time, IP address, and user agent.
- `get_session_does_not_expose_session_token` — Ensures the response does not include the raw token.
- `get_session_returns_error_when_session_lookup_fails` — Handles database errors.
- `get_session_returns_error_when_refresh_fails` — Handles session refresh errors.
- `get_session_returns_error_when_user_lookup_fails` — Handles user lookup errors.

`list_sessions`

- `list_sessions_returns_active_user_sessions` — Returns unexpired sessions for the authenticated user.
- `list_sessions_excludes_expired_sessions` — Filters out expired sessions.
- `list_sessions_returns_empty_list_when_no_active_sessions` — Returns an empty list.
- `list_sessions_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `list_sessions_rejects_missing_current_session` — Returns `InvalidCredentials`.
- `list_sessions_rejects_expired_current_session` — Returns `InvalidCredentials`.
- `list_sessions_rejects_current_session_owned_by_another_user` — Rejects a user/session mismatch.
- `list_sessions_rejects_stale_current_session` — Returns `SessionNotFresh`.
- `list_sessions_returns_session_metadata` — Maps IP address, user agent, creation time, and expiry.
- `list_sessions_does_not_expose_session_tokens` — Ensures no raw session token appears in the response.
- `list_sessions_propagates_database_errors` — Handles session lookup failures.

## Session::Revoke - `handlers/session/revoke.rs`

`revoke_session`

- `revoke_session_deletes_owned_target_session` — Revokes another session belonging to the current user.
- `revoke_session_can_revoke_current_session` — Revokes the current session.
- `revoke_session_clears_cookie_when_current_session_revoked` — Clears the cookie when the current session is deleted.
- `revoke_session_does_not_clear_cookie_when_other_session_revoked` — Keeps the current session cookie when revoking another session.
- `revoke_session_returns_false_for_unknown_target` — Returns `success: false` when the target doesn't exist.
- `revoke_session_returns_false_for_other_users_session` — Does not delete a session belonging to another user.
- `revoke_session_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `revoke_session_rejects_missing_current_session` — Returns `InvalidCredentials`.
- `revoke_session_rejects_expired_current_session` — Returns `InvalidCredentials`.
- `revoke_session_rejects_current_session_user_mismatch` — Rejects a mismatched authenticated user.
- `revoke_session_rejects_stale_current_session` — Returns `SessionNotFresh`.
- `revoke_session_propagates_lookup_errors` — Handles session lookup failures.
- `revoke_session_propagates_delete_errors` — Handles session deletion failures.

`revoke_sessions`

- `revoke_sessions_deletes_all_user_sessions` — Deletes all sessions belonging to the current user.
- `revoke_sessions_clears_current_session_cookie` — Clears the current session cookie.
- `revoke_sessions_does_not_delete_other_users_sessions` — Verifies the deletion is scoped to the current user.
- `revoke_sessions_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `revoke_sessions_rejects_missing_current_session` — Returns `InvalidCredentials`.
- `revoke_sessions_rejects_expired_current_session` — Returns `InvalidCredentials`.
- `revoke_sessions_rejects_current_session_user_mismatch` — Rejects a mismatched user/session.
- `revoke_sessions_rejects_stale_current_session` — Returns `SessionNotFresh`.
- `revoke_sessions_propagates_database_errors` — Handles session lookup and bulk deletion errors.

`revoke_other_sessions`

- `revoke_other_sessions_deletes_other_user_sessions` — Deletes the user's other sessions.
- `revoke_other_sessions_preserves_current_session` — Ensures the current session ID is excluded.
- `revoke_other_sessions_does_not_clear_current_session_cookie` — Keeps the current session active.
- `revoke_other_sessions_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `revoke_other_sessions_rejects_missing_current_session` — Returns `InvalidCredentials`.
- `revoke_other_sessions_rejects_expired_current_session` — Returns `InvalidCredentials`.
- `revoke_other_sessions_rejects_current_session_user_mismatch` — Rejects a mismatched user/session.
- `revoke_other_sessions_rejects_stale_current_session` — Returns `SessionNotFresh`.
- `revoke_other_sessions_propagates_database_errors` — Handles lookup and deletion failures.

## User::Update - `handlers/user/update.rs`

`update_user`

- `update_user_updates_name` — Updates the authenticated user's display name.
- `update_user_updates_image` — Updates the profile image.
- `update_user_removes_image_when_null` — Explicitly sets the image to `None` when JSON contains `"image": null`.
- `update_user_preserves_image_when_omitted` — Leaves the existing image unchanged when the field is omitted.
- `update_user_updates_name_and_image_together` — Updates both fields in one request.
- `update_user_rejects_empty_update` — Returns `NoFieldsToUpdate` when neither field is supplied.
- `update_user_rejects_invalid_name` — Returns `InvalidName`.
- `update_user_accepts_valid_name` — Accepts a name that passes the configured validation.
- `update_user_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `update_user_rejects_missing_user` — Returns `UserNotFound` when the authenticated user's record cannot be found.
- `update_user_returns_updated_user` — Returns the updated user in the response.
- `update_user_propagates_database_errors` — Handles lookup and update errors.

## User::Delete - `handlers/user/delete.rs`

`delete_user`

- `delete_user_deletes_account_immediately` — Deletes the user when no verification sender is configured and immediate deletion is permitted.
- `delete_user_rejects_disabled_feature` — Returns `FeatureDisabled`.
- `delete_user_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `delete_user_rejects_invalid_request_origin` — Rejects missing or invalid origin.
- `delete_user_rejects_disallowed_callback_url` — Rejects a disallowed callback URL.
- `delete_user_rejects_missing_current_session` — Returns `InvalidCredentials`.
- `delete_user_rejects_expired_current_session` — Rejects expired sessions.
- `delete_user_rejects_current_session_user_mismatch` — Rejects a session belonging to another user.
- `delete_user_rejects_missing_user` — Returns `UserNotFound`.
- `delete_user_verifies_supplied_password` — Accepts a correct current password.
- `delete_user_rejects_incorrect_password` — Returns `InvalidPassword`.
- `delete_user_rejects_password_without_credential_account` — Returns `CredentialAccountNotFound`.
- `delete_user_rejects_password_without_password_hash` — Returns `CredentialAccountNotFound`.
- `delete_user_rejects_password_exceeding_maximum_length` — Returns `InvalidPassword` when the supplied password exceeds the configured maximum.
- `delete_user_returns_password_verification_error` — Handles Argon2 verification failures.
- `delete_user_requires_fresh_session_when_password_omitted` — Returns `SessionNotFresh` when the session is too old.
- `delete_user_allows_fresh_session_without_password` — Allows deletion without a password when the session is fresh.
- `delete_user_does_not_require_fresh_session_when_password_supplied` — Exercises the password-authentication branch instead of session freshness validation.
- `delete_user_creates_verification_when_sender_configured` — Stores a deletion verification and sends the email.
- `delete_user_stores_correct_verification_value` — Stores the authenticated user's ID as the verification value.
- `delete_user_builds_callback_url` — Includes the configured callback URL in the deletion link.
- `delete_user_returns_verification_sent_response` — Returns the verification-sent response without deleting the user.
- `delete_user_removes_verification_when_email_delivery_fails` — Cleans up the verification after delivery failure.
- `delete_user_returns_delivery_error_when_email_fails` — Returns `VerificationEmailDeliveryFailed`.
- `delete_user_deletes_account_immediately_when_no_sender` — Deletes the user directly when no sender exists.
- `delete_user_clears_session_cookie_after_immediate_deletion` — Sets the removal cookie.
- `delete_user_returns_user_not_found_when_delete_returns_false` — Returns `UserNotFound` if the database reports no deleted user.
- `delete_user_propagates_database_errors` — Handles session, user, verification, and deletion errors.

`delete_user_callback`

- `delete_user_callback_deletes_user_with_valid_token` — Consumes a valid token and deletes the authenticated user's account.
- `delete_user_callback_rejects_disabled_feature` — Returns `FeatureDisabled`.
- `delete_user_callback_rejects_missing_authenticated_session` — Rejects unauthenticated requests.
- `delete_user_callback_rejects_invalid_request_origin` — Rejects missing or invalid origin.
- `delete_user_callback_rejects_disallowed_callback_url` — Rejects a disallowed callback URL.
- `delete_user_callback_rejects_unknown_token` — Returns `InvalidVerificationToken`.
- `delete_user_callback_rejects_expired_token` — Returns `VerificationExpired`.
- `delete_user_callback_rejects_token_for_another_user` — Returns `InvalidVerificationToken` when the verification value doesn't match the authenticated user.
- `delete_user_callback_consumes_verification` — Ensures the deletion token is consumed.
- `delete_user_callback_returns_user_not_found_when_deletion_fails` — Returns `UserNotFound` when the user deletion reports false.
- `delete_user_callback_redirects_after_deletion` — Redirects to the supplied callback URL.
- `delete_user_callback_clears_session_cookie_after_redirect` — Sets the removal cookie on the redirect.
- `delete_user_callback_returns_json_without_callback_url` — Returns the success JSON response when no callback URL exists.
- `delete_user_callback_clears_session_cookie_without_redirect` — Sets the removal cookie on the JSON response.
- `delete_user_callback_propagates_database_errors` — Handles verification consumption and user deletion failures.

## **Recommended additional request-deserialization tests**

These are not individual handler business-logic tests, but they're worth including because the request structs consistently use `deny_unknown_fields`, custom field names, and optional values.

- `request_deserialization_rejects_unknown_fields` — Unknown JSON properties are rejected.
- `request_deserialization_uses_camel_case_fields` — Verifies fields such as `callbackURL`, `rememberMe`, and `disableRedirect`.
- `request_deserialization_preserves_optional_callback_url` — Handles omitted and supplied callback URLs.
- `request_deserialization_defaults_remember_me_for_sign_up` — Defaults to false.
- `request_deserialization_defaults_remember_me_for_sign_in` — Defaults to true.
- `request_deserialization_defaults_disable_redirect` — Defaults to false.
- `request_deserialization_defaults_revoke_other_sessions` — Defaults to false.
- `update_user_deserialization_distinguishes_omitted_image_from_null` — Preserves the distinction required by `Option<Option<String>>`.
- `request_deserialization_accepts_optional_scopes` — Handles omitted and explicitly supplied scopes.
- `request_deserialization_accepts_optional_password_reset_token` — Handles body and query token representations.
