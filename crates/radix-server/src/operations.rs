//! Optional MCP stdio adapter. Dispatch only explicitly requested, read-only searches.
use radix_store::AuditFilter;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

const MAX_FRAME: usize = 16_384;
const PROTOCOL: &str = "2025-11-25";
const TOOL: &str = "audit_search";
const NAS_POLICY_TOOL: &str = "nas_policy_inspect";

#[derive(PartialEq)]
enum Phase {
    New,
    Negotiated,
    Ready,
}

// Distinguish a missing notification ID from an invalid explicit null.
fn present_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    jsonrpc: String,
    #[serde(default, deserialize_with = "present_id")]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// A read-only tool invocation accepted by the MCP adapter.
pub(crate) enum ToolCall {
    /// Address filter, result limit, optional exact NAS ID, and offset.
    AuditSearch(AuditFilter, u16, Option<String>, u32),
    /// Device ID, optional literal NAS ID substring, result limit, and
    /// optional history offset.
    NasPolicyInspect(String, Option<String>, u16, u32),
}

#[derive(Deserialize)]
struct Invocation {
    params: Call,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    name: String,
    arguments: Query,
    _meta: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    address: String,
    limit: u16,
    #[serde(default)]
    nas_id: Option<String>,
    #[serde(default)]
    offset: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NasPolicyQuery {
    device: String,
    #[serde(default)]
    nas: Option<String>,
    limit: u16,
    #[serde(default)]
    history_offset: Option<u32>,
}

#[derive(Deserialize)]
struct NasPolicyInvocation {
    params: NasPolicyCall,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NasPolicyCall {
    name: String,
    arguments: NasPolicyQuery,
    _meta: Option<serde::de::IgnoredAny>,
}

fn valid_device(device: &str) -> bool {
    !device.is_empty() && device.len() <= 256 && !device.chars().any(char::is_control)
}

fn valid_nas_filter(nas: &str) -> bool {
    !nas.is_empty()
        && nas.len() <= 64
        && nas
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn arguments(raw: &[u8], params: &Value) -> Option<ToolCall> {
    // Struct visitors also accept positional arrays. Require named arguments
    // and parse the original bytes so duplicate names cannot be overwritten.
    if !params["arguments"].is_object() {
        return None;
    }
    match params["name"].as_str()? {
        TOOL => {
            let call = serde_json::from_slice::<Invocation>(raw).ok()?.params;
            let Query {
                address,
                limit,
                nas_id,
                offset,
            } = call.arguments;
            let offset = offset.unwrap_or(0);
            if call.name != TOOL
                || !(1..=100).contains(&limit)
                || nas_id.as_deref().is_some_and(|nas| !valid_nas_filter(nas))
                || offset > radix_store::MAX_AUDIT_SEARCH_OFFSET
            {
                return None;
            }
            Some(ToolCall::AuditSearch(
                address.parse().ok()?,
                limit,
                nas_id,
                offset,
            ))
        }
        NAS_POLICY_TOOL => {
            let call = serde_json::from_slice::<NasPolicyInvocation>(raw)
                .ok()?
                .params;
            let NasPolicyQuery {
                device,
                nas,
                limit,
                history_offset,
            } = call.arguments;
            let history_offset = history_offset.unwrap_or(0);
            if call.name != NAS_POLICY_TOOL
                || !valid_device(&device)
                || !(1..=100).contains(&limit)
                || nas.as_deref().is_some_and(|nas| !valid_nas_filter(nas))
                || history_offset > radix_store::MAX_NAS_POLICY_HISTORY_OFFSET
            {
                return None;
            }
            Some(ToolCall::NasPolicyInspect(
                device,
                nas,
                limit,
                history_offset,
            ))
        }
        _ => None,
    }
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn parse_error() -> Value {
    error(Value::Null, -32700, "Parse error")
}

fn dispatch(
    raw: &[u8],
    phase: &mut Phase,
    search: &mut impl FnMut(ToolCall) -> Option<Value>,
) -> Option<Value> {
    let invalid = || error(Value::Null, -32600, "Invalid request");
    let request = match serde_json::from_slice::<Request>(raw) {
        Ok(r) if raw.trim_ascii_start().starts_with(b"{") && r.jsonrpc == "2.0" => r,
        Err(e) if e.is_syntax() || e.is_eof() => return Some(parse_error()),
        _ => return Some(invalid()),
    };
    let params = request.params;
    let Some(id) = request.id else {
        if request.method == "notifications/initialized"
            && *phase == Phase::Negotiated
            && (params.is_null() || params.is_object())
        {
            *phase = Phase::Ready;
        }
        return None;
    };
    if !(id.is_string() || id.is_i64() || id.is_u64()) {
        return Some(invalid());
    }
    let result = match request.method.as_str() {
        "ping" => json!({}),
        "initialize" => {
            if *phase != Phase::New {
                return Some(error(id, -32600, "Already initialized"));
            }
            if !params["protocolVersion"].is_string()
                || !params["capabilities"].is_object()
                || !params["clientInfo"]["name"].is_string()
                || !params["clientInfo"]["version"].is_string()
            {
                return Some(error(id, -32602, "Invalid params"));
            }
            *phase = Phase::Negotiated;
            json!({
                "protocolVersion":PROTOCOL,
                "capabilities":{"tools":{}},
                "serverInfo":{"name":"radix-server","version":env!("CARGO_PKG_VERSION")}
            })
        }
        "tools/list" | "tools/call" if *phase != Phase::Ready => {
            return Some(error(id, -32002, "Server not initialized"));
        }
        "tools/list" => {
            if !params.is_null() && (!params.is_object() || !params["cursor"].is_null()) {
                return Some(error(id, -32602, "Invalid params"));
            }
            json!({"tools":[{
                "name":TOOL,
                "description":"Search redacted authorization history for an IPv4 or IPv6 address or aligned CIDR. Optionally restrict results to one exact NAS ID with nas_id, which separates branches that reuse the same address space, and skip newer matching traces with offset to reach older history. Results cannot establish ownership or live access.",
                "inputSchema":{
                    "type":"object", "additionalProperties":false, "required":["address","limit"],
                    "properties":{
                        "address":{"type":"string"},
                        "limit":{"type":"integer","minimum":1,"maximum":100},
                        "nas_id":{"type":"string","minLength":1,"maxLength":64},
                        "offset":{"type":"integer","minimum":0,"maximum":1000000}
                    }
                },
                "annotations":{"readOnlyHint":true,"openWorldHint":false}
            },{
                "name":NAS_POLICY_TOOL,
                "description":"Inspect registered NAS devices, their active per-NAS VLAN overrides and immutable override history for one device, newest first. Optionally restrict NAS IDs by a literal substring and skip newer history revisions with history_offset to reach older ones. Results describe configured policy, not live access.",
                "inputSchema":{
                    "type":"object", "additionalProperties":false, "required":["device","limit"],
                    "properties":{
                        "device":{"type":"string"},
                        "nas":{"type":"string"},
                        "limit":{"type":"integer","minimum":1,"maximum":100},
                        "history_offset":{"type":"integer","minimum":0,"maximum":1000000}
                    }
                },
                "annotations":{"readOnlyHint":true,"openWorldHint":false}
            }]})
        }
        "tools/call" => {
            let Some(call) = arguments(raw, &params) else {
                return Some(error(id, -32602, "Invalid params"));
            };
            let (text, failed) = match search(call) {
                Some(events) => (events.to_string(), false),
                None => (String::from("Read-only query unavailable"), true),
            };
            json!({"content":[{"type":"text","text":text}],"isError":failed})
        }
        _ => return Some(error(id, -32601, "Method not found")),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

pub(crate) fn serve(
    mut input: impl BufRead,
    mut output: impl Write,
    mut search: impl FnMut(ToolCall) -> Option<Value>,
) -> io::Result<()> {
    let mut phase = Phase::New;
    let mut frame = Vec::with_capacity(MAX_FRAME + 2);
    loop {
        frame.clear();
        // Allow either LF or CRLF after the payload. Consume any oversized
        // remainder without allocating for it or treating it as a new request.
        let count = input
            .by_ref()
            .take((MAX_FRAME + 2) as u64)
            .read_until(b'\n', &mut frame)?;
        if count == 0 {
            return Ok(());
        }
        let response = if let Some(line) = frame.strip_suffix(b"\n") {
            let raw = line.strip_suffix(b"\r").unwrap_or(line);
            if raw.len() > MAX_FRAME {
                Some(parse_error())
            } else {
                dispatch(raw, &mut phase, &mut search)
            }
        } else {
            input.skip_until(b'\n')?;
            Some(parse_error())
        };
        if let Some(response) = response {
            writeln!(output, "{response}")?;
            output.flush()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_frame_discards_embedded_request_and_recovers() {
        let ping = r#"{"jsonrpc":"2.0","id":"p","method":"ping"}"#;
        let exact = format!("{ping:<MAX_FRAME$}");
        let input = format!("{exact}\r\n{exact} \n{exact}  {ping}\n{ping}\n{ping}");
        let mut output = Vec::new();
        serve(
            io::BufReader::with_capacity(5, input.as_bytes()),
            &mut output,
            |_| unreachable!(),
        )
        .unwrap();
        let replies: Vec<Value> = output
            .lines()
            .map(|s| serde_json::from_str(&s.unwrap()).unwrap())
            .collect();
        assert_eq!(replies.len(), 5);
        for i in [0, 3] {
            assert_eq!(replies[i]["id"], "p");
            assert_eq!(replies[i]["result"], json!({}));
        }
        for i in [1, 2, 4] {
            assert_eq!(replies[i], parse_error());
        }
    }

    #[test]
    fn ambiguous_calls_and_notifications_never_reach_the_store() {
        let mut phase = Phase::Ready;
        let mut never = |_| unreachable!();
        for args in [
            r#"{"limit":1,"limit":2,"address":"::1"}"#,
            r#"{"address":"::1","limit":1,"role":"admin"}"#,
            r#"{"address":"::1","limit":1,"nas_id":"lab","nas_id":"other"}"#,
            r#"{"address":"::1","limit":1,"nas_id":""}"#,
            r#"{"address":"::1","limit":1,"nas_id":"bad nas"}"#,
            r#"{"address":"::1","limit":1,"nas":"lab"}"#,
            r#"{"address":"::1","limit":1,"offset":-1}"#,
            r#"{"address":"::1","limit":1,"offset":"1"}"#,
            r#"{"address":"::1","limit":1,"offset":1.5}"#,
            r#"{"address":"::1","limit":1,"offset":1000001}"#,
            r#"{"address":"::1","limit":1,"offset":0,"offset":1}"#,
            r#"{"address":"::1","limit":1,"history_offset":1}"#,
            r#"["::1",1]"#,
        ] {
            let raw = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"audit_search","arguments":{args}}}}}"#
            );
            let reply = dispatch(raw.as_bytes(), &mut phase, &mut never).unwrap();
            assert_eq!(reply, error(json!(1), -32602, "Invalid params"));
        }
        let notice = br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"audit_search","arguments":{"address":"::1","limit":1}}}"#;
        assert!(dispatch(notice, &mut phase, &mut never).is_none());
    }
}
