## Auth::Social - `handlers/auth/social.rs`

`callback`

- `callback_rejects_invalid_provider_callback_url` — Handles an invalid provider callback URL.
- `callback_identifies_sign_in_flow` — Dispatches a sign-in transaction to the sign-in callback handler.
- `callback_identifies_account_link_flow` — Dispatches a linking transaction to the account-link callback handler.
- `callback_reads_browser_binding_cookie` — Passes the corresponding state-specific cookie to the selected flow.
- `callback_handles_missing_browser_binding_cookie` — Exercises the missing-cookie path in the selected callback handler.

`handle_oauth_callback` *(tested through `callback`)*

- `oauth_callback_rejects_missing_transaction` — Rejects an unknown transaction.
- `oauth_callback_rejects_already_consumed_transaction` — Rejects a transaction that can no longer be consumed.
- `oauth_callback_rejects_expired_consumed_transaction` — Rejects a transaction that expires before consumption completes.
- `oauth_callback_rejects_missing_provider_client` — Returns `ProviderClientMissing`.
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

- `identify_oauth_callback_propagates_database_errors` — Propagates lookup errors.

**Note:** The two callback implementation helpers are private. Test them through the public `callback` endpoint rather than exposing them solely to make tests possible.

## Account::Info - `handlers/account/info.rs`

`list_accounts`

- `list_accounts_propagates_database_errors` — Propagates account lookup errors.

`account_info`

- `account_info_propagates_database_errors` — Propagates database failures.

## Account::Token - `handlers/account/token.rs`


## Account::Linking - `handlers/account/linking.rs`

`link_social_account`

- `link_social_account_validates_current_link_session` — Rejects an invalid, expired, or stale linking session.
- `link_social_account_rejects_missing_oauth_client` — Returns `ProviderClientMissing`.
- `link_social_account_rejects_missing_oidc_client` — Returns `ProviderClientMissing` when the provider requires OIDC.
- `link_social_account_uses_oidc_nonce_for_oidc_provider` — Creates a nonce and uses the OIDC authorization flow.
- `link_social_account_propagates_authorization_url_errors` — Maps provider authorization URL failures.
- `link_social_account_propagates_transaction_persistence_errors` — Handles verification persistence errors.

`unlink_account`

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

## Session::Info - `handlers/session/info.rs`

`get_session`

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
