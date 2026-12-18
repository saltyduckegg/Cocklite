pub(crate) const GPT_6_2_SOL_MODEL_ID: &str = "gpt-6.2-sol";
pub(crate) const GPT_6_2_ASTRA_MODEL_ID: &str = "gpt-6.2-astra";
pub(crate) const GPT_6_2_MODELS: [&str; 2] = [GPT_6_2_SOL_MODEL_ID, GPT_6_2_ASTRA_MODEL_ID];
pub(crate) const RECOMMENDED_FRONTIER_MODELS: [&str; 8] = [
    "gpt-6.3-astra",
    GPT_6_2_SOL_MODEL_ID,
    GPT_6_2_ASTRA_MODEL_ID,
    "gpt-6.1-terra",
    "gpt-6.1-sol",
    "gpt-6-astra",
    "gpt-6-sol",
    "gpt-6-luna",
];
const RECOMMENDED_5_6_MODELS: [&str; 3] = ["gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra"];
fn normalized_id(id: &str) -> String {
    id.trim().to_ascii_lowercase()
}

fn required_string<'a>(model: &'a Map<String, Value>, field: &str) -> Result<&'a str, String> {
    model
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("field {field} must be a non-empty string"))
}

fn normalize_integer_fields(catalog: &mut Value) {
    for array in ["models", "model_overrides"] {
        if let Some(models) = catalog.get_mut(array).and_then(Value::as_array_mut) {
            for model in models {
                for field in ["context_window", "max_context_window", "priority"] {
                    if let Some(value) = model.get_mut(field) {
                        *value = Value::from(integer_value(value).unwrap());
                    }
                }
            }
        }
    }
}

fn integer_value(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| {
        let value = value.as_f64()?;
        if value.is_finite()
            && value.fract() == 0.0
            && value >= 0.0
            && value < 9_223_372_036_854_775_808.0
        {
            Some(value as i64)
        } else {
            None
        }
    })
}

fn required_integer(
    model: &Map<String, Value>,
    field: &str,
    positive: bool,
) -> Result<i64, String> {
    let value = model
        .get(field)
        .and_then(integer_value)
        .ok_or_else(|| format!("field {field} must be an integer"))?;
    if value < 0 || (positive && value == 0) {
        return Err(format!(
            "field {field} must be {}",
            if positive { "positive" } else { "nonnegative" }
        ));
    }
    Ok(value)
}

fn validate_model(model: &Map<String, Value>, partial: bool) -> Result<(), String> {
    let slug = required_string(model, "slug")?;
    if model["slug"].as_str() != Some(slug) {
        return Err("model slug must not contain surrounding whitespace".to_string());
    }
    for field in [
        "slug",
        "display_name",
        "description",
        "minimal_client_version",
        "visibility",
        "default_reasoning_level",
    ] {
        if !partial || field == "slug" || model.contains_key(field) {
            required_string(model, field)?;
        }
    }
    if model.get("base_instructions").is_some_and(|value| !value.is_null()) {
        required_string(model, "base_instructions")?;
    } else if !partial && !model.get("model_messages")
        .and_then(|value| value.get("instructions_template"))
        .and_then(Value::as_str)
        .is_some_and(|text| !text.trim().is_empty())
    {
        return Err("model requires base_instructions or a model_messages instructions_template".into());
    }
    for field in ["context_window", "max_context_window", "priority"] {
        if !partial || model.contains_key(field) {
            required_integer(model, field, field != "priority")?;
        }
    }
    if let (Some(context), Some(max)) =
        (model.get("context_window"), model.get("max_context_window"))
    {
        if integer_value(context).unwrap() > integer_value(max).unwrap() {
            return Err("context_window exceeds max_context_window".to_string());
        }
    }
    if model
        .get("supported_in_api")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err("supported_in_api must be a boolean".to_string());
    }
    if !partial || model.contains_key("supported_reasoning_levels") {
        let levels = model
            .get("supported_reasoning_levels")
            .and_then(Value::as_array)
            .filter(|levels| !levels.is_empty())
            .ok_or("supported_reasoning_levels must be a non-empty array")?;
        let mut seen = HashSet::new();
        for level in levels {
            let level = level
                .as_object()
                .ok_or("reasoning level must be an object")?;
            let effort = required_string(level, "effort")?;
            if !seen.insert(effort) {
                return Err(format!("duplicate reasoning effort {effort}"));
            }
        }
        if let Some(default) = model.get("default_reasoning_level") {
            if !seen.contains(default.as_str().unwrap().trim()) {
                return Err("default_reasoning_level is not supported".to_string());
            }
        }
    }
    Ok(())
}

/// 校验目录结构。不要求任何特定型号存在：上游会下线或改名模型，兜底模板由
/// 协议层从现有条目中挑选，因此这里只校验各条目自身是否完整。
fn validate_catalog(catalog: &Value) -> Result<(), String> {
    let document = catalog.as_object().ok_or("catalog must be an object")?;
    let models = document
        .get("models")
        .and_then(Value::as_array)
        .filter(|models| !models.is_empty())
        .ok_or("catalog models must be a non-empty array")?;
    let mut by_id = HashMap::new();
    for model in models {
        let model = model.as_object().ok_or("model must be an object")?;
        validate_model(model, false)?;
        let id = normalized_id(required_string(model, "slug")?);
        if by_id.insert(id.clone(), model).is_some() {
            return Err(format!("duplicate model slug {id}"));
        }
    }
    if let Some(overrides) = document.get("model_overrides") {
        let overrides = overrides
            .as_array()
            .ok_or("model_overrides must be an array")?;
        let mut seen = HashSet::new();
        for model in overrides {
            let model = model
                .as_object()
                .ok_or("model override must be an object")?;
            validate_model(model, true)?;
            let id = normalized_id(required_string(model, "slug")?);
            if !seen.insert(id.clone()) {
                return Err(format!("duplicate model override slug {id}"));
            }
            // 覆盖项可以指向目录里没有的型号；此时拿任意一个完整条目做基底，
            // 只用于补全未声明的必填字段，不依赖具体型号存在。
            let base = by_id
                .get(&id)
                .or_else(|| by_id.get("gpt-5.5"))
                .or_else(|| by_id.values().next())
                .ok_or("catalog has no models to validate overrides against")?;
            let mut combined = (*base).clone();
            combined.extend(model.clone());
            validate_model(&combined, false)?;
        }
    }
    Ok(())
}
