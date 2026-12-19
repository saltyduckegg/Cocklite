use crate::{
    package, protocol,
    runtime::{Lane, Runtime},
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::{get, post},
};
use eventsource_stream::Eventsource;
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::{convert::Infallible, sync::Arc};
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct App {
    pub runtime: Arc<Runtime>,
    pub api: String,
    pub admin: String,
}
fn authorized(headers: &HeaderMap, key: &str) -> bool {
    key.len() >= 32
        && headers
            .get("authorization")
            .is_some_and(|v| bool::from(v.as_bytes().ct_eq(format!("Bearer {key}").as_bytes())))
}
fn error(code: StatusCode) -> Response {
    (
        code,
        Json(json!({"error":{"message":code.canonical_reason(),"type":"gateway_error"}})),
    )
        .into_response()
}
pub fn health() -> Router {
    Router::new().route("/healthz", get(|| async { "ok" }))
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/v1/models", get(models))
        .route("/v1/chat/completions", post(chat))
        .route("/v1/responses", post(responses))
        .route(
            "/control/{op}/{revision}",
            post(control).layer(DefaultBodyLimit::max(128 << 20)),
        )
        .layer(DefaultBodyLimit::max(16 << 20))
        .with_state(app)
}
async fn models(State(app): State<App>, headers: HeaderMap) -> Response {
    if !authorized(&headers, &app.api) {
        return error(StatusCode::UNAUTHORIZED);
    }
    let policy = app.runtime.policy.read().await;
    let mut ids = policy.models.keys().collect::<Vec<_>>();
    ids.sort_by_key(|id| if *id == "gpt-5.4" { 0 } else { 1 });
    let data = ids
        .into_iter()
        .map(|id| {
            json!({
                "id":id,"object":"model","owned_by":"openai","created":0
            })
        })
        .collect::<Vec<_>>();
    Json(json!({"object":"list","data":data})).into_response()
}
async fn control(
    State(app): State<App>,
    Path((op, revision)): Path<(String, u64)>,
    headers: HeaderMap,
    data: Bytes,
) -> Response {
    if !authorized(&headers, &app.admin) {
        return error(StatusCode::UNAUTHORIZED);
    }
    let s = app.runtime;
    let result = tokio::spawn(async move {
        match op.as_str() {
            "status" => s.status().await,
            "preview" | "apply" => {
                s.change(
                    Some(package::open(&s.root, &data)?),
                    (op == "apply").then_some(revision),
                )
                .await
            }
            "rollback" => s.change(None, Some(revision)).await,
            _ => anyhow::bail!("unknown operation"),
        }
    })
    .await;
    match result {
        Ok(Ok(v)) => Json(v).into_response(),
        _ => error(StatusCode::CONFLICT),
    }
}
async fn chat(State(a): State<App>, h: HeaderMap, b: Bytes) -> Response {
    infer(a, h, b, true).await
}
async fn responses(State(a): State<App>, h: HeaderMap, b: Bytes) -> Response {
    infer(a, h, b, false).await
}
async fn infer(app: App, h: HeaderMap, b: Bytes, chat: bool) -> Response {
    if !authorized(&h, &app.api) {
        return error(StatusCode::UNAUTHORIZED);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&b) else {
        return error(StatusCode::BAD_REQUEST);
    };
    let stream = body["stream"] == true;
    let Ok(mut input) = protocol::request(body, chat) else {
        return error(StatusCode::BAD_REQUEST);
    };
    let requested_model = input["model"].as_str().unwrap().to_owned();
    let model = requested_model
        .rsplit_once('/')
        .map(|(_, id)| id)
        .unwrap_or(&requested_model)
        .to_owned();
    let target_model = {
        let policy = app.runtime.policy.read().await;
        let Some(target) = policy.resolve(&model) else {
            return error(StatusCode::BAD_REQUEST);
        };
        target
    };
    input["model"] = target_model.into();
    let session = h
        .get("x-codex-session-id")
        .or_else(|| h.get("session-id"))
        .and_then(|v| v.to_str().ok());
    let s = app.runtime;
    for lane in s.candidates_for(session, &model).await {
        if !lane.ready().await {
            continue;
        }
        let Ok(permit) = s.permit(&lane).await else {
            continue;
        };
        let Ok(token) = s.token(&lane).await else {
            lane.cool(60);
            continue;
        };
        let req = lane
            .authorize(lane.client.post(&s.targets.responses), token)
            .header("Accept", "text/event-stream")
            .header("OpenAI-Beta", "responses=experimental")
            .json(&input);
        // No replay once the inference transport may have seen the request.
        let res = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                lane.cool(30);
                if e.is_connect() {
                    continue;
                }
                return error(StatusCode::BAD_GATEWAY);
            }
        };
        if !res.status().is_success() {
            let code = res.status();
            if matches!(code.as_u16(), 401 | 403 | 429) {
                lane.cool(120);
            }
            return error(match code.as_u16() {
                400 | 422 | 429 => code,
                _ => StatusCode::BAD_GATEWAY,
            });
        }
        if stream {
            s.remember(session, &lane).await;
            return streaming(lane, permit, res, model, chat);
        }
        let result = collect(res, &model, chat).await;
        drop(permit);
        s.remember(session, &lane).await;
        return match result {
            Ok(v) => Json(v).into_response(),
            Err(_) => error(StatusCode::BAD_GATEWAY),
        };
    }
    error(StatusCode::SERVICE_UNAVAILABLE)
}
async fn collect(res: reqwest::Response, model: &str, chat: bool) -> Result<Value> {
    let mut events = res.bytes_stream().eventsource();
    while let Some(event) = events.next().await {
        let v: Value = serde_json::from_str(&event?.data)?;
        ensure!(!matches!(
            v["type"].as_str(),
            Some("error" | "response.failed")
        ));
        if v["type"] == "response.completed" {
            let r = &v["response"];
            ensure!(r.is_object());
            return if chat {
                protocol::completion(r, model)
            } else {
                Ok(r.clone())
            };
        }
    }
    anyhow::bail!("incomplete response")
}
fn streaming(
    lane: Arc<Lane>,
    permit: tokio::sync::OwnedSemaphorePermit,
    res: reqwest::Response,
    model: String,
    chat: bool,
) -> Response {
    let output = async_stream::stream! {
        let _lease = (lane,permit);
        let mut events = res.bytes_stream().eventsource();
        let mut translator = protocol::ChatStream::new(model);
        while let Some(Ok(event)) = events.next().await {
            let Ok(e) = serde_json::from_str::<Value>(&event.data) else { break };
            let Some(kind) = e["type"].as_str() else { break };
            if matches!(kind, "response.failed" | "response.incomplete" | "error") { break }
            if chat {
                match translator.event(&e) {
                    Ok(Some(chunk)) => yield Ok::<_,Infallible>(Event::default().data(chunk.to_string())),
                    Ok(None) => continue,
                    Err(_) => break,
                }
            } else {
                if !kind.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { break }
                yield Ok(Event::default().event(kind).data(event.data));
            }
            if kind == "response.completed" {
                if chat { yield Ok(Event::default().data("[DONE]")); }
                return
            }
        }
        yield Ok(Event::default().event("error").data(r#"{"type":"error","error":{"message":"incomplete upstream response"}}"#));
    };
    Sse::new(output)
        .keep_alive(KeepAlive::default())
        .into_response()
}
