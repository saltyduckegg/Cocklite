use serde::{Deserialize, Serialize};

fn default_token_source_mode() -> String {
    "managed".to_string()
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Codex 认证模式
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CodexAuthMode {
    OAuth,
    Apikey,
}

impl Default for CodexAuthMode {
    fn default() -> Self {
        Self::OAuth
    }
}

/// Codex API Key 账号的模型提供商模式
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CodexApiProviderMode {
    OpenaiBuiltin,
    Custom,
}

impl Default for CodexApiProviderMode {
    fn default() -> Self {
        Self::OpenaiBuiltin
    }
}

/// Codex config.toml 快捷配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodexQuickConfig {
    pub context_window_1m: bool,
    pub auto_compact_token_limit: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_model_context_window: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_auto_compact_token_limit: Option<i64>,
}

/// Codex 账号数据结构
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodexAccount {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub auth_mode: CodexAuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openai_api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub api_provider_mode: CodexApiProviderMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_provider_name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub api_supports_websockets: bool,
    #[serde(default)]
    pub bound_oauth_use_local_gateway: bool,
    pub user_id: Option<String>,
    pub plan_type: Option<String>,
    pub account_id: Option<String>,
    pub organization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_identity: Option<CodexAgentIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_structure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_note: Option<String>,
    /// 账号级出口代理。留空时继续使用全局/API 服务代理。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy_url: Option<String>,
    pub tokens: CodexTokens,
    #[serde(default)]
    pub token_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_updated_at: Option<i64>,
    #[serde(default = "default_token_source_mode")]
    pub token_source_mode: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_reauth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth_reason: Option<String>,
    pub quota: Option<CodexQuota>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_error: Option<CodexQuotaErrorInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_updated_at: Option<i64>,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
    pub last_used: i64,
}

/// Codex Token 数据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodexTokens {
    pub id_token: String,
    pub access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// Codex Agent Identity credentials from the official auth.json format.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodexAgentIdentity {
    #[serde(alias = "agentRuntimeId")]
    pub agent_runtime_id: String,
    #[serde(alias = "agentPrivateKey")]
    pub agent_private_key: String,
    #[serde(default, alias = "taskId", skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(alias = "accountId")]
    pub account_id: String,
    #[serde(alias = "chatgptUserId")]
    pub chatgpt_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, alias = "planType", skip_serializing_if = "Option::is_none")]
    pub plan_type: Option<String>,
    #[serde(default, alias = "chatgptAccountIsFedramp")]
    pub chatgpt_account_is_fedramp: bool,
}

/// Codex 配额数据（5小时配额 + 周配额）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodexQuota {
    /// 5小时配额百分比 (0-100)
    pub hourly_percentage: i32,
    /// 5小时配额重置时间 (Unix timestamp)
    pub hourly_reset_time: Option<i64>,
    /// 主窗口时长（分钟）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hourly_window_minutes: Option<i64>,
    /// 主窗口是否存在（接口返回）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hourly_window_present: Option<bool>,
    /// 周配额百分比 (0-100)
    pub weekly_percentage: i32,
    /// 周配额重置时间 (Unix timestamp)
    pub weekly_reset_time: Option<i64>,
    /// 次窗口时长（分钟）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekly_window_minutes: Option<i64>,
    /// 次窗口是否存在（接口返回）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekly_window_present: Option<bool>,
    /// 原始响应数据
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_data: Option<serde_json::Value>,
}

/// Codex 配额错误信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodexQuotaErrorInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub message: String,
    pub timestamp: i64,
}

