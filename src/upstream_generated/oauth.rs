const CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const TOKEN_ENDPOINT: &str = "https://auth.openai.com/oauth/token";
const ORIGINATOR: &str = "Codex Desktop";
const TOKEN_REFRESH_SKEW_SECONDS: i64 = 300;
fn apply_codex_auth_identity_headers(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    request
        .header(
            "User-Agent",
            format!(
                "{}/{} ({}; {})",
                ORIGINATOR,
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
        )
        .header("originator", ORIGINATOR)
}
fn extract_token_error_code(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value
        .get("error")
        .and_then(|item| item.as_str())
        .or_else(|| {
            value
                .get("error")
                .and_then(|item| item.get("code"))
                .and_then(|item| item.as_str())
        })
        .or_else(|| value.get("code").and_then(|item| item.as_str()))
        .map(|item| item.to_string())
}
fn is_jwt_token_expired(token: &str) -> bool {
    let Some(exp) = jwt_token_expiration_timestamp(token) else {
        return true;
    };

    exp < chrono::Utc::now().timestamp() + TOKEN_REFRESH_SKEW_SECONDS
}

pub fn jwt_token_expiration_timestamp(token: &str) -> Option<i64> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }

    let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
    let payload_str = String::from_utf8(payload_bytes).ok()?;
    let payload: serde_json::Value = serde_json::from_str(&payload_str).ok()?;
    payload.get("exp").and_then(|value| value.as_i64())
}

pub fn is_id_token_expired(id_token: &str) -> bool {
    is_jwt_token_expired(id_token.trim())
}
pub fn is_token_expired(access_token: &str) -> bool {
    is_jwt_token_expired(access_token)
}
fn resolve_refreshed_id_token(
    token_response: &serde_json::Value,
    current_id_token: Option<&str>,
) -> Result<String, String> {
    if let Some(id_token) = token_response
        .get("id_token")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !is_id_token_expired(id_token) {
            return Ok(id_token.to_string());
        }
    }

    if let Some(id_token) = current_id_token
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        // OAuth refresh responses are allowed to omit id_token. Keep the old
        // value long enough to persist a possibly rotated refresh_token.
        return Ok(id_token.to_string());
    }

    // Codex app-server authentication is based on access_token. Persist the
    // rotated token chain even when the response omits the optional OIDC token.
    Ok(String::new())
}

pub async fn refresh_access_token_with_fallback(client:&reqwest::Client, endpoint:&str,
    refresh_token: &str,
    current_id_token: Option<&str>,
) -> Result<CodexTokens, String> {
    

    logger::log_info("Codex Token 刷新中...");

    let response = apply_codex_auth_identity_headers(client.post(endpoint).timeout(std::time::Duration::from_secs(30)))
        .json(&serde_json::json!({
            "client_id": CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }))
        .send()
        .await
        .map_err(|e| format!("Token 刷新请求失败: {}", e))?;

    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|e| format!("读取响应失败: {}", e))?;

    if !status.is_success() {
        let error_code = extract_token_error_code(&body);
        logger::log_error(&format!(
            "Token 刷新失败: status={}, error_code={:?}, body_len={}",
            status,
            error_code,
            body.len()
        ));
        let mut message = format!("Token 刷新失败: status={}", status);
        if let Some(code) = error_code {
            message.push_str(&format!(", error_code={}", code));
        }
        message.push_str(&format!(", body_len={}", body.len()));
        return Err(message);
    }

    logger::log_info("Codex Token 刷新成功");

    let token_response: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("解析 Token 响应失败: {}", e))?;

    refreshed_tokens_from_response(&token_response, refresh_token, current_id_token)
}

fn refreshed_tokens_from_response(
    token_response: &serde_json::Value,
    refresh_token: &str,
    current_id_token: Option<&str>,
) -> Result<CodexTokens, String> {
    let id_token = resolve_refreshed_id_token(token_response, current_id_token)?;

    let access_token = token_response
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or("响应中缺少 access_token")?
        .to_string();

    let new_refresh_token = token_response
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| Some(refresh_token.to_string()));

    Ok(CodexTokens {
        id_token,
        access_token,
        refresh_token: new_refresh_token,
    })
}
