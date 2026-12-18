use crate::{package::field, runtime::now};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn request(mut body: Value, chat: bool) -> Result<Value> {
    field(&body, "model")?;
    let mut instructions = body["instructions"].as_str().unwrap_or_default().to_owned();
    if chat {
        let mut input = vec![];
        for msg in body["messages"].as_array().context("messages")? {
            let role = field(msg, "role")?;
            let content = &msg["content"];
            match role {
                "system" | "developer" => {
                    if !instructions.is_empty() {
                        instructions.push('\n');
                    }
                    if let Some(parts) = content.as_array() {
                        for p in parts {
                            instructions.push_str(field(p, "text")?);
                        }
                    } else {
                        instructions.push_str(content.as_str().context("system")?);
                    }
                }
                "tool" => {
                    let call_id = field(msg, "tool_call_id")?;
                    input.push(
                        json!({"type":"function_call_output","call_id":call_id,"output":content}),
                    );
                }
                "user" | "assistant" => {
                    if !content.is_null() && content != "" {
                        let parts = chat_content(role, content)?;
                        if !parts.is_empty() {
                            input.push(json!({"role":role,"content":parts}));
                        }
                    }
                    for call in msg["tool_calls"].as_array().into_iter().flatten() {
                        let f = &call["function"];
                        input.push(json!({
                            "type":"function_call", "call_id":field(call,"id")?,
                            "name":field(f,"name")?, "arguments":field(f,"arguments")?
                        }));
                    }
                }
                _ => bail!("role"),
            }
        }
        body["input"] = json!(input);
        if let Some(tools) = body["tools"].as_array_mut() {
            for tool in tools {
                ensure!(tool["type"] == "function");
                let mut f = tool["function"].take();
                field(&f, "name")?;
                f["type"] = json!("function");
                *tool = f;
            }
        }
        if body["tool_choice"].is_object() {
            body["tool_choice"] =
                json!({"type":"function","name":field(&body["tool_choice"]["function"],"name")?});
        }
        if let Some(e) = body["reasoning_effort"].as_str() {
            body["reasoning"] = json!({"effort":e});
        }
    } else if let Some(s) = body["input"].as_str() {
        body["input"] = json!([{"role":"user","content":[{"type":"input_text","text":s}]}]);
    }
    // This pool accepts self-contained history only. Stored references can
    // belong to a different account and cannot safely follow round-robin.
    ensure!(body["previous_response_id"].is_null() && body["conversation"].is_null());
    for item in body["input"].as_array().context("input")? {
        ensure!(item["type"] != "item_reference" && item["encrypted_content"].is_null());
        for part in item["content"].as_array().into_iter().flatten() {
            ensure!(part["file_id"].is_null());
        }
    }
    body.as_object_mut().unwrap().retain(|k, _| {
        matches!(
            k.as_str(),
            "model"
                | "input"
                | "tools"
                | "tool_choice"
                | "parallel_tool_calls"
                | "reasoning"
                | "include"
                | "text"
                | "service_tier"
                | "prompt_cache_key"
        )
    });
    body["instructions"] = json!(instructions);
    body["stream"] = json!(true);
    body["store"] = json!(false);
    Ok(body)
}

fn chat_content(role: &str, content: &Value) -> Result<Vec<Value>> {
    let text = if role == "assistant" {
        "output_text"
    } else {
        "input_text"
    };
    if let Some(s) = content.as_str() {
        return Ok(vec![json!({"type":text,"text":s})]);
    }
    let mut parts = vec![];
    for part in content.as_array().context("content")? {
        parts.push(match field(part, "type")? {
            "text" => json!({"type":text,"text":field(part,"text")?}),
            "image_url" => {
                json!({"type":"input_image","image_url":field(&part["image_url"],"url")?})
            }
            _ => bail!("content"),
        });
    }
    Ok(parts)
}

fn usage(r: &Value) -> Value {
    let u = &r["usage"];
    json!({"prompt_tokens":u["input_tokens"],"completion_tokens":u["output_tokens"],"total_tokens":u["total_tokens"]})
}
pub fn completion(r: &Value, model: &str) -> Result<Value> {
    let mut text = String::new();
    let mut calls = vec![];
    for item in r["output"].as_array().context("missing output")? {
        if item["type"] == "function_call" {
            calls.push(json!({"id":item["call_id"],"type":"function","function":{"name":item["name"],"arguments":item["arguments"]}}));
        }
        for part in item["content"].as_array().into_iter().flatten() {
            if let Some(s) = part["text"].as_str() {
                text.push_str(s);
            }
        }
    }
    let mut message = json!({"role":"assistant","content":text});
    let finish = if calls.is_empty() {
        "stop"
    } else {
        message["tool_calls"] = json!(calls);
        "tool_calls"
    };
    Ok(
        json!({"id":r["id"],"object":"chat.completion","created":now(),"model":model,"choices":[{"index":0,"message":message,"finish_reason":finish}],"usage":usage(r)}),
    )
}

pub struct ChatStream {
    id: String,
    created: u64,
    model: String,
    calls: BTreeMap<u64, (usize, bool)>,
    started: bool,
}
impl ChatStream {
    pub fn new(model: String) -> Self {
        Self {
            id: format!("chatcmpl-{}", rand::random::<u64>()),
            created: now(),
            model,
            calls: BTreeMap::new(),
            started: false,
        }
    }
    pub fn event(&mut self, e: &Value) -> Result<Option<Value>> {
        let mut finish = Value::Null;
        let mut delta = match field(e, "type")? {
            "response.created" => json!({}),
            "response.output_text.delta" => json!({"content":e["delta"]}),
            "response.output_item.added" if e["item"]["type"] == "function_call" => {
                let item = &e["item"];
                let index = self.calls.len();
                self.calls
                    .insert(e["output_index"].as_u64().context("index")?, (index, false));
                json!({"tool_calls":[{"index":index,"id":field(item,"call_id")?,"type":"function","function":{"name":field(item,"name")?,"arguments":""}}]})
            }
            "response.function_call_arguments.delta" | "response.function_call_arguments.done" => {
                let (index, sent) = self
                    .calls
                    .get_mut(&e["output_index"].as_u64().context("index")?)
                    .context("unknown call")?;
                let args = if e["delta"].is_string() {
                    &e["delta"]
                } else if *sent {
                    return Ok(None);
                } else {
                    &e["arguments"]
                };
                *sent = true;
                json!({"tool_calls":[{"index":index,"function":{"arguments":args}}]})
            }
            "response.completed" => {
                finish = json!(if self.calls.is_empty() {
                    "stop"
                } else {
                    "tool_calls"
                });
                json!({})
            }
            _ => return Ok(None),
        };
        if !self.started {
            delta["role"] = json!("assistant");
            self.started = true;
        }
        let mut chunk = json!({"id":self.id,"object":"chat.completion.chunk","created":self.created,"model":self.model,"choices":[{"index":0,"delta":delta,"finish_reason":finish}]});
        if !finish.is_null() {
            chunk["usage"] = usage(&e["response"]);
        }
        Ok(Some(chunk))
    }
}
