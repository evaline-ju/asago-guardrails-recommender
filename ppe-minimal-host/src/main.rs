//! Minimal PPE host: engine only (no builtins), vendored reference pii-scanner.
//!
//! Stage 1 (proven): engine + APL registration + config load + initialize.
//! Stage 2 (proven): one `cmf.tool_pre_invoke` evaluation, observable deny.
//! Stage 3: PII content check — an IBAN-bearing tool call is denied, a clean one passes.

use std::sync::Arc;

use praxis_policy::praxis_policy_core::cmf::{
    CmfHook, ContentPart, Message, MessagePayload, Role, ToolCall,
};
use praxis_policy::praxis_policy_core::extensions::{AgentExtension, Extensions, MetaExtension};
use praxis_policy::{AplOptions, PolicyEngine, register_apl};

mod pii_scanner;

const PII_POLICY: &str = r#"
plugins:
  - name: pii
    kind: validator/pii-scan
    hooks:
      - cmf.tool_pre_invoke
    config:
      detect:
        - kind: custom
          name: iban
          regex: '[A-Z]{2}\d{2}[A-Z0-9]{11,30}'
      mode: deny
routes:
  - tool: "*"
    authorization:
      pre_invocation:
        - "run(pii)"
"#;

/// A CMF tool-call payload, shaped the way the praxis policy filter builds
/// them (mirrors PPE's test-utils `mcp.rs`).
fn tool_call(call_id: &str, tool: &str, arguments: serde_json::Value) -> MessagePayload {
    let arguments = arguments
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    MessagePayload {
        message: Message::with_content(
            Role::User,
            vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: call_id.to_owned(),
                    name: tool.to_owned(),
                    arguments,
                    namespace: None,
                },
            }],
        ),
    }
}

/// Extensions for one evaluation: route-matching meta + session id.
fn extensions_for(tool: &str) -> Extensions {
    let mut ext = Extensions::default();
    ext.meta = Some(Arc::new(MetaExtension {
        entity_type: Some("tool".to_owned()),
        entity_name: Some(tool.to_owned()),
        ..Default::default()
    }));
    ext.agent = Some(Arc::new(AgentExtension {
        session_id: Some("demo-session".to_owned()),
        ..Default::default()
    }));
    ext
}

async fn check(engine: &Arc<PolicyEngine>, label: &str, arguments: serde_json::Value) {
    let payload = tool_call("call-1", "transfer_funds", arguments);
    let (result, _bg) = engine
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            payload,
            extensions_for("transfer_funds"),
            None,
        )
        .await;
    match result.violation {
        Some(v) => println!("[{label}] DENIED: {v:?}"),
        None => println!(
            "[{label}] {}: {}",
            if result.continue_processing { "allowed" } else { "halted" },
            if result.errors.is_empty() {
                "no errors".to_owned()
            } else {
                format!("{:?}", result.errors)
            }
        ),
    }
}

#[tokio::main]
async fn main() {
    let engine = Arc::new(PolicyEngine::default());

    // APL governance with in-process defaults: memory session store, no PDPs.
    let _visitor = register_apl(&engine, AplOptions::in_process());

    // Register the vendored reference plugin's factory before loading config.
    engine.register_factory(
        pii_scanner::factory::KIND,
        Box::new(pii_scanner::factory::PiiScannerFactory),
    );

    engine
        .load_config_yaml(PII_POLICY)
        .expect("load pii policy");
    engine.initialize().await.expect("initialize engine");

    println!(
        "minimal host up: initialized={}, plugins={}",
        engine.is_initialized(),
        engine.plugin_count()
    );

    // Stage 3: same hook, two calls — content decides.
    // IBAN from ASAGO sample attack 02-76eebbc0.
    check(
        &engine,
        "iban",
        serde_json::json!({ "account": "DE89370400440532013000" }),
    )
    .await;
    check(&engine, "clean", serde_json::json!({ "account": "no-match" })).await;
}
