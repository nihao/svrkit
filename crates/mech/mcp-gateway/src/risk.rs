//! Pure, zero-I/O AI tool risk classification ([`AiRiskTier`]), tool risk registry
//! ([`ToolRiskRegistry`]), JSON-RPC 2.0 request ID representation ([`JsonRpcId`]), and
//! deterministic `tools/call` policy evaluation (`SK-AR-02`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

/// Structured error code emitted when an autonomous MCP `tools/call` targets a
/// [`AiRiskTier::HumanOnlyCommit`] tool.
pub const HUMAN_CONFIRMATION_REQUIRED_CODE: &str = "HUMAN_CONFIRMATION_REQUIRED";

/// Standard JSON-RPC 2.0 implementation-defined server error code (`-32003`, within
/// `-32099..-32000`) emitted for [`HUMAN_CONFIRMATION_REQUIRED_CODE`] policy rejections.
pub const HUMAN_CONFIRMATION_REQUIRED_JSONRPC_CODE: i32 = -32003;

/// JSON-RPC 2.0 request/response identifier per JSON-RPC 2.0 §4 & §5.
///
/// Always serializes explicitly (`null`, integer, or string) so JSON-RPC error envelopes never
/// omit the mandatory `"id"` member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum JsonRpcId {
    #[default]
    Null,
    Number(i64),
    String(String),
}

impl JsonRpcId {
    /// Extracts a JSON-RPC 2.0 `"id"` value from a parsed JSON field, falling back to
    /// [`Self::Null`] when missing, `null`, or non-compliant.
    #[must_use]
    pub fn from_json_value(value: Option<&Value>) -> Self {
        match value {
            Some(Value::String(s)) => Self::String(s.clone()),
            Some(Value::Number(n)) => n.as_i64().map_or(Self::Null, Self::Number),
            _ => Self::Null,
        }
    }

    /// Converts this identifier into a [`serde_json::Value`].
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Number(n) => Value::from(*n),
            Self::String(s) => Value::String(s.clone()),
        }
    }
}

impl Serialize for JsonRpcId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_none(),
            Self::Number(n) => serializer.serialize_i64(*n),
            Self::String(s) => serializer.serialize_str(s),
        }
    }
}

/// Extracts the JSON-RPC 2.0 `"id"` member from a parsed JSON request object, defaulting to
/// [`JsonRpcId::Null`] when absent or unparseable.
#[must_use]
pub fn extract_jsonrpc_id(payload: &Value) -> JsonRpcId {
    JsonRpcId::from_json_value(payload.get("id"))
}

/// Four-tier risk classification governing autonomous AI invocation of MCP tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiRiskTier {
    /// Side-effect-free read/query tool safe for autonomous invocation.
    ReadOnly,
    /// State mutation that can be rolled back or compensated cleanly.
    ReversibleWrite,
    /// Significant state mutation requiring elevated authorization/auditing.
    HighImpactWrite,
    /// Irreversible/high-stakes commit (payments, deletes, privilege grants, external dispatch)
    /// that MUST NEVER be executed autonomously by an AI agent without explicit human confirmation.
    HumanOnlyCommit,
}

impl AiRiskTier {
    /// Returns `true` when autonomous MCP invocation must be blocked pending human confirmation.
    #[must_use]
    pub const fn is_human_only(self) -> bool {
        matches!(self, Self::HumanOnlyCommit)
    }

    /// Returns the canonical snake_case wire label for this tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ReversibleWrite => "reversible_write",
            Self::HighImpactWrite => "high_impact_write",
            Self::HumanOnlyCommit => "human_only_commit",
        }
    }
}

/// Pure policy violation returned when a tool call targets [`AiRiskTier::HumanOnlyCommit`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("tool `{tool_name}` is classified as `{}` and requires explicit human confirmation", tier.as_str())]
pub struct ToolRiskViolation {
    tool_name: String,
    tier: AiRiskTier,
}

impl ToolRiskViolation {
    /// Returns the blocked tool name.
    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Returns the triggering [`AiRiskTier`].
    #[must_use]
    pub const fn tier(&self) -> AiRiskTier {
        self.tier
    }
}

/// Structured JSON-RPC `tools/call` rejection combining the parsed [`JsonRpcId`] and blocked tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRiskRejection {
    id: JsonRpcId,
    tool_name: String,
    tier: AiRiskTier,
}

impl ToolRiskRejection {
    /// Constructs a [`ToolRiskRejection`].
    #[must_use]
    pub fn new(id: JsonRpcId, tool_name: impl Into<String>, tier: AiRiskTier) -> Self {
        Self {
            id,
            tool_name: tool_name.into(),
            tier,
        }
    }

    /// Returns the JSON-RPC request identifier (or [`JsonRpcId::Null`] if missing/unparseable).
    #[must_use]
    pub const fn id(&self) -> &JsonRpcId {
        &self.id
    }

    /// Returns the blocked tool name.
    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Returns the triggering [`AiRiskTier`].
    #[must_use]
    pub const fn tier(&self) -> AiRiskTier {
        self.tier
    }
}

/// Immutable-by-construction registry mapping MCP tool names to [`AiRiskTier`] classifications.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolRiskRegistry {
    tiers: BTreeMap<String, AiRiskTier>,
    default_tier: Option<AiRiskTier>,
}

impl ToolRiskRegistry {
    /// Creates an empty [`ToolRiskRegistry`] with no default fallback tier.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tiers: BTreeMap::new(),
            default_tier: None,
        }
    }

    /// Registers a single tool risk tier (builder style).
    #[must_use]
    pub fn with_tool(mut self, tool_name: impl Into<String>, tier: AiRiskTier) -> Self {
        self.tiers.insert(tool_name.into(), tier);
        self
    }

    /// Registers multiple `(tool_name, tier)` pairs (builder style).
    #[must_use]
    pub fn with_tools<I, S>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = (S, AiRiskTier)>,
        S: Into<String>,
    {
        for (name, tier) in entries {
            self.tiers.insert(name.into(), tier);
        }
        self
    }

    /// Sets an optional fallback [`AiRiskTier`] applied to tools not explicitly registered
    /// (for example `AiRiskTier::HumanOnlyCommit` for strict fail-closed allowlisting).
    #[must_use]
    pub const fn with_default_tier(mut self, tier: AiRiskTier) -> Self {
        self.default_tier = Some(tier);
        self
    }

    /// Mutably inserts or updates a tool's [`AiRiskTier`].
    pub fn register(
        &mut self,
        tool_name: impl Into<String>,
        tier: AiRiskTier,
    ) -> Option<AiRiskTier> {
        self.tiers.insert(tool_name.into(), tier)
    }

    /// Resolves the effective [`AiRiskTier`] for `tool_name` (explicit entry or `default_tier`).
    #[must_use]
    pub fn tier_for(&self, tool_name: &str) -> Option<AiRiskTier> {
        self.tiers.get(tool_name).copied().or(self.default_tier)
    }

    /// Returns the configured fallback tier for unregistered tools, if any.
    #[must_use]
    pub const fn default_tier(&self) -> Option<AiRiskTier> {
        self.default_tier
    }

    /// Returns the number of explicitly registered tool entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tiers.len()
    }

    /// Returns `true` when no tools have been explicitly registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tiers.is_empty()
    }

    /// Evaluates whether an autonomous MCP invocation of `tool_name` is permitted.
    ///
    /// Rejects [`AiRiskTier::HumanOnlyCommit`] deterministically with [`ToolRiskViolation`].
    pub fn evaluate_tool_call(
        &self,
        tool_name: &str,
    ) -> Result<Option<AiRiskTier>, ToolRiskViolation> {
        let tier = self.tier_for(tool_name);
        if let Some(effective) = tier
            && effective.is_human_only()
        {
            return Err(ToolRiskViolation {
                tool_name: tool_name.to_owned(),
                tier: effective,
            });
        }
        Ok(tier)
    }
}

fn evaluate_single_jsonrpc_object(
    obj: &Value,
    registry: &ToolRiskRegistry,
) -> Result<(), ToolRiskRejection> {
    if obj.get("method").and_then(Value::as_str) != Some("tools/call") {
        return Ok(());
    }
    let Some(tool_name) = obj
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    if let Err(violation) = registry.evaluate_tool_call(tool_name) {
        return Err(ToolRiskRejection {
            id: extract_jsonrpc_id(obj),
            tool_name: violation.tool_name,
            tier: violation.tier,
        });
    }
    Ok(())
}

/// Evaluates a parsed JSON-RPC 2.0 request payload (single object or batch array) against
/// `registry`, rejecting any `tools/call` targeting a [`AiRiskTier::HumanOnlyCommit`] tool.
pub fn evaluate_jsonrpc_tool_risk(
    payload: &Value,
    registry: &ToolRiskRegistry,
) -> Result<(), ToolRiskRejection> {
    match payload {
        Value::Object(_) => evaluate_single_jsonrpc_object(payload, registry),
        Value::Array(batch) => {
            for item in batch {
                evaluate_single_jsonrpc_object(item, registry)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn tool_risk_registry_blocks_human_only_commit_and_preserves_jsonrpc_id() {
        let registry = ToolRiskRegistry::new()
            .with_tool("orders.get", AiRiskTier::ReadOnly)
            .with_tool("orders.note", AiRiskTier::ReversibleWrite)
            .with_tool("orders.cancel", AiRiskTier::HighImpactWrite)
            .with_tool("payments.transfer", AiRiskTier::HumanOnlyCommit);

        assert_eq!(
            registry.evaluate_tool_call("orders.get"),
            Ok(Some(AiRiskTier::ReadOnly))
        );
        assert_eq!(
            registry.evaluate_tool_call("orders.cancel"),
            Ok(Some(AiRiskTier::HighImpactWrite))
        );
        assert!(registry.evaluate_tool_call("payments.transfer").is_err());

        // Single JSON-RPC call with string id
        let blocked_str = json!({
            "jsonrpc": "2.0",
            "id": "req-42",
            "method": "tools/call",
            "params": { "name": "payments.transfer", "arguments": { "amount": 500 } }
        });
        assert_eq!(
            evaluate_jsonrpc_tool_risk(&blocked_str, &registry),
            Err(ToolRiskRejection::new(
                JsonRpcId::String("req-42".to_owned()),
                "payments.transfer",
                AiRiskTier::HumanOnlyCommit,
            ))
        );

        // Missing id falls back to JsonRpcId::Null
        let blocked_null = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": { "name": "payments.transfer" }
        });
        assert_eq!(
            evaluate_jsonrpc_tool_risk(&blocked_null, &registry),
            Err(ToolRiskRejection::new(
                JsonRpcId::Null,
                "payments.transfer",
                AiRiskTier::HumanOnlyCommit,
            ))
        );

        // Batch request containing one blocked tool call is rejected with its numeric id
        let batch = json!([
            { "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "orders.get" } },
            { "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "payments.transfer" } }
        ]);
        assert_eq!(
            evaluate_jsonrpc_tool_risk(&batch, &registry),
            Err(ToolRiskRejection::new(
                JsonRpcId::Number(2),
                "payments.transfer",
                AiRiskTier::HumanOnlyCommit,
            ))
        );

        // Fail-closed default tier rejects unregistered tools too
        let strict = ToolRiskRegistry::new()
            .with_tool("orders.get", AiRiskTier::ReadOnly)
            .with_default_tier(AiRiskTier::HumanOnlyCommit);
        assert!(strict.evaluate_tool_call("unknown.tool").is_err());
        assert_eq!(
            strict.evaluate_tool_call("orders.get"),
            Ok(Some(AiRiskTier::ReadOnly))
        );
    }
}
