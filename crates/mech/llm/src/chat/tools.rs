//! Function/tool definitions, selection policies, tool calls, incremental deltas, and bounded
//! streaming [`ToolCallAccumulator`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::ProtocolError;

/// Default maximum number of distinct tool calls buffered by [`ToolCallAccumulator`].
pub const DEFAULT_MAX_TOOL_CALLS: usize = 64;
/// Default maximum accumulated arguments payload bytes for a single tool call (`256 KiB`).
pub const DEFAULT_MAX_TOOL_ARGUMENTS_BYTES_PER_CALL: usize = 256 * 1024;
/// Default maximum cumulative arguments payload bytes across all tool calls (`1 MiB`).
pub const DEFAULT_MAX_TOTAL_TOOL_ARGUMENTS_BYTES: usize = 1024 * 1024;

/// Controls how the model selects among declared function tools.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolChoice {
    /// Model decides whether to call a tool or reply directly.
    Auto,
    /// Forbids tool calls on this turn (useful for final synthesis turns).
    None,
    /// Requires the model to invoke at least one declared tool.
    Required,
    /// Forces the model to invoke the specifically named tool.
    Named(String),
}

/// A single function/tool invocation produced or supplied in a conversation turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    name: String,
    arguments: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thought_signature: Option<String>,
}

impl ToolCall {
    /// Creates a [`ToolCall`] with `name` and structured `arguments`.
    #[must_use]
    pub fn new(name: impl Into<String>, arguments: Value) -> Self {
        Self {
            id: None,
            name: name.into(),
            arguments,
            thought_signature: None,
        }
    }

    /// Attaches an optional provider call identifier.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Attaches an opaque provider thought signature for multi-turn replay.
    #[must_use]
    pub fn with_thought_signature(mut self, signature: impl Into<String>) -> Self {
        self.thought_signature = Some(signature.into());
        self
    }

    /// Returns the optional provider call identifier.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// Returns the invoked function/tool name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the parsed JSON arguments payload.
    #[must_use]
    pub const fn arguments(&self) -> &Value {
        &self.arguments
    }

    /// Returns the optional opaque provider thought signature.
    #[must_use]
    pub fn thought_signature(&self) -> Option<&str> {
        self.thought_signature.as_deref()
    }
}

/// An incremental tool-call chunk emitted by an SSE stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallDelta {
    index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    arguments_delta: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    arguments_value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thought_signature: Option<String>,
}

impl ToolCallDelta {
    /// Creates a new incremental tool-call delta targeting slot `index`.
    #[must_use]
    pub const fn new(index: usize) -> Self {
        Self {
            index,
            id: None,
            name: None,
            arguments_delta: String::new(),
            arguments_value: None,
            thought_signature: None,
        }
    }

    /// Sets the provider call identifier for this slot.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Sets or appends the function/tool name fragment for this slot.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Attaches an incremental JSON arguments text fragment.
    #[must_use]
    pub fn with_arguments_delta(mut self, delta: impl Into<String>) -> Self {
        self.arguments_delta = delta.into();
        self
    }

    /// Attaches a complete structured arguments JSON value (for atomic-argument providers).
    #[must_use]
    pub fn with_arguments_value(mut self, value: Value) -> Self {
        self.arguments_value = Some(value);
        self
    }

    /// Attaches an opaque provider thought signature.
    #[must_use]
    pub fn with_thought_signature(mut self, signature: impl Into<String>) -> Self {
        self.thought_signature = Some(signature.into());
        self
    }

    /// Returns the slot index of this tool call.
    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Returns the optional provider call identifier.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// Returns the optional function/tool name fragment.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Returns the incremental JSON arguments text fragment.
    #[must_use]
    pub fn arguments_delta(&self) -> &str {
        &self.arguments_delta
    }

    /// Returns the complete structured arguments JSON value, if supplied atomically.
    #[must_use]
    pub const fn arguments_value(&self) -> Option<&Value> {
        self.arguments_value.as_ref()
    }

    /// Returns the optional opaque provider thought signature.
    #[must_use]
    pub fn thought_signature(&self) -> Option<&str> {
        self.thought_signature.as_deref()
    }
}

/// Function/tool schema declaration passed to a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    parameters: Value,
}

impl ToolDefinition {
    /// Creates a [`ToolDefinition`] with `name` and JSON Schema `parameters`.
    #[must_use]
    pub fn new(name: impl Into<String>, parameters: Value) -> Self {
        Self {
            name: name.into(),
            description: None,
            parameters,
        }
    }

    /// Attaches a human-readable tool description.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Returns the declared tool name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the optional tool description.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Returns the JSON Schema parameters specification.
    #[must_use]
    pub const fn parameters(&self) -> &Value {
        &self.parameters
    }
}

/// Pure, bounded accumulator that stitches streaming [`ToolCallDelta`] chunks into finalized
/// [`ToolCall`]s.
///
/// Enforces explicit bounds on:
/// - total distinct tool call count (`max_tool_calls`, default [`DEFAULT_MAX_TOOL_CALLS`] = `64`),
/// - per-call arguments buffer bytes (`max_arguments_bytes_per_call`, default `256 KiB`),
/// - cumulative arguments bytes across all calls (`max_total_arguments_bytes`, default `1 MiB`),
///
/// failing closed with [`ProtocolError::ToolCallLimitExceeded`] before allocating past any limit.
#[derive(Debug, Clone)]
pub struct ToolCallAccumulator {
    entries: BTreeMap<usize, PendingToolCall>,
    max_tool_calls: usize,
    max_arguments_bytes_per_call: usize,
    max_total_arguments_bytes: usize,
    total_arguments_bytes: usize,
}

impl Default for ToolCallAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Default, Clone)]
struct PendingToolCall {
    id: Option<String>,
    name: String,
    arguments_buf: String,
    arguments_value: Option<Value>,
    arguments_bytes: usize,
    thought_signature: Option<String>,
}

impl ToolCallAccumulator {
    /// Creates an empty accumulator with default bounds (`64` calls, `256 KiB` / call, `1 MiB` total).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            max_tool_calls: DEFAULT_MAX_TOOL_CALLS,
            max_arguments_bytes_per_call: DEFAULT_MAX_TOOL_ARGUMENTS_BYTES_PER_CALL,
            max_total_arguments_bytes: DEFAULT_MAX_TOTAL_TOOL_ARGUMENTS_BYTES,
            total_arguments_bytes: 0,
        }
    }

    /// Creates an empty accumulator with explicit bounds.
    #[must_use]
    pub const fn with_limits(
        max_tool_calls: usize,
        max_arguments_bytes_per_call: usize,
        max_total_arguments_bytes: usize,
    ) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_tool_calls,
            max_arguments_bytes_per_call,
            max_total_arguments_bytes,
            total_arguments_bytes: 0,
        }
    }

    /// Overrides the maximum distinct tool call count.
    #[must_use]
    pub const fn with_max_tool_calls(mut self, max_tool_calls: usize) -> Self {
        self.max_tool_calls = max_tool_calls;
        self
    }

    /// Overrides the per-call arguments byte limit.
    #[must_use]
    pub const fn with_max_arguments_bytes_per_call(mut self, max_bytes: usize) -> Self {
        self.max_arguments_bytes_per_call = max_bytes;
        self
    }

    /// Overrides the cumulative total arguments byte limit across all calls.
    #[must_use]
    pub const fn with_max_total_arguments_bytes(mut self, max_bytes: usize) -> Self {
        self.max_total_arguments_bytes = max_bytes;
        self
    }

    /// Returns the maximum distinct tool call count bound.
    #[must_use]
    pub const fn max_tool_calls(&self) -> usize {
        self.max_tool_calls
    }

    /// Returns the per-call arguments byte bound.
    #[must_use]
    pub const fn max_arguments_bytes_per_call(&self) -> usize {
        self.max_arguments_bytes_per_call
    }

    /// Returns the cumulative arguments byte bound across all calls.
    #[must_use]
    pub const fn max_total_arguments_bytes(&self) -> usize {
        self.max_total_arguments_bytes
    }

    /// Returns the current number of tracked distinct tool calls.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no tool calls have been accumulated yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the cumulative arguments bytes currently buffered across all calls.
    #[must_use]
    pub const fn total_arguments_bytes(&self) -> usize {
        self.total_arguments_bytes
    }

    /// Merges a streaming [`ToolCallDelta`] into its indexed slot while enforcing explicit memory
    /// and call-count bounds.
    pub fn push(&mut self, delta: ToolCallDelta) -> Result<(), ProtocolError> {
        let is_new_slot = !self.entries.contains_key(&delta.index);
        if is_new_slot && self.entries.len() >= self.max_tool_calls {
            return Err(ProtocolError::ToolCallLimitExceeded {
                reason: "max_tool_calls",
                limit: self.max_tool_calls,
            });
        }

        let current_call_bytes = self
            .entries
            .get(&delta.index)
            .map_or(0, |entry| entry.arguments_bytes);

        let delta_bytes = if let Some(ref val) = delta.arguments_value {
            serde_json::to_string(val)
                .map(|s| s.len())
                .unwrap_or(usize::MAX)
        } else {
            delta.arguments_delta.len()
        };

        let next_call_bytes = if delta.arguments_value.is_some() {
            delta_bytes
        } else {
            current_call_bytes.saturating_add(delta_bytes)
        };
        if next_call_bytes > self.max_arguments_bytes_per_call {
            return Err(ProtocolError::ToolCallLimitExceeded {
                reason: "max_arguments_bytes_per_call",
                limit: self.max_arguments_bytes_per_call,
            });
        }

        let next_total_bytes = self
            .total_arguments_bytes
            .saturating_sub(current_call_bytes)
            .saturating_add(next_call_bytes);
        if next_total_bytes > self.max_total_arguments_bytes {
            return Err(ProtocolError::ToolCallLimitExceeded {
                reason: "max_total_arguments_bytes",
                limit: self.max_total_arguments_bytes,
            });
        }

        let entry = self.entries.entry(delta.index).or_default();
        if let Some(id) = delta.id {
            entry.id = Some(id);
        }
        if let Some(name) = delta.name {
            entry.name.push_str(&name);
        }
        if !delta.arguments_delta.is_empty() {
            entry.arguments_buf.push_str(&delta.arguments_delta);
        }
        if let Some(val) = delta.arguments_value {
            entry.arguments_value = Some(val);
        }
        entry.arguments_bytes = next_call_bytes;
        self.total_arguments_bytes = next_total_bytes;

        if let Some(sig) = delta.thought_signature {
            entry.thought_signature = Some(sig);
        }
        Ok(())
    }

    /// Consumes the accumulator and parses all accumulated tool calls into [`ToolCall`]s.
    pub fn finish(self) -> Result<Vec<ToolCall>, ProtocolError> {
        let mut calls = Vec::with_capacity(self.entries.len());
        for (_, pending) in self.entries {
            if pending.name.is_empty() {
                return Err(ProtocolError::MissingField("tool_calls[].function.name"));
            }
            let arguments = if let Some(val) = pending.arguments_value {
                val
            } else if pending.arguments_buf.trim().is_empty() {
                Value::Object(Map::new())
            } else {
                serde_json::from_str::<Value>(&pending.arguments_buf)
                    .map_err(|_| ProtocolError::InvalidToolArguments)?
            };
            calls.push(ToolCall {
                id: pending.id,
                name: pending.name,
                arguments,
                thought_signature: pending.thought_signature,
            });
        }
        Ok(calls)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_call_accumulator_preserves_thought_signature_and_enforces_bounds()
    -> Result<(), ProtocolError> {
        let mut acc = ToolCallAccumulator::new();
        acc.push(
            ToolCallDelta::new(0)
                .with_id("call_1")
                .with_name("lookup")
                .with_arguments_value(serde_json::json!({ "id": 7 }))
                .with_thought_signature("sig-abc-123"),
        )?;
        let calls = acc.finish()?;
        assert_eq!(calls.len(), 1);
        let first = calls
            .first()
            .ok_or(ProtocolError::MissingField("calls[0]"))?;
        assert_eq!(first.thought_signature(), Some("sig-abc-123"));

        let mut max_calls = ToolCallAccumulator::with_limits(2, 64, 128);
        max_calls.push(ToolCallDelta::new(0).with_name("a"))?;
        max_calls.push(ToolCallDelta::new(1).with_name("b"))?;
        assert_eq!(
            max_calls.push(ToolCallDelta::new(2).with_name("c")),
            Err(ProtocolError::ToolCallLimitExceeded {
                reason: "max_tool_calls",
                limit: 2,
            })
        );

        let mut per_call = ToolCallAccumulator::with_limits(4, 10, 100);
        per_call.push(
            ToolCallDelta::new(0)
                .with_name("a")
                .with_arguments_delta("123456"),
        )?;
        assert_eq!(
            per_call.push(ToolCallDelta::new(0).with_arguments_delta("78901")),
            Err(ProtocolError::ToolCallLimitExceeded {
                reason: "max_arguments_bytes_per_call",
                limit: 10,
            })
        );

        let mut total_bound = ToolCallAccumulator::with_limits(4, 10, 15);
        total_bound.push(
            ToolCallDelta::new(0)
                .with_name("a")
                .with_arguments_delta("1234567890"),
        )?;
        assert_eq!(
            total_bound.push(
                ToolCallDelta::new(1)
                    .with_name("b")
                    .with_arguments_delta("123456"),
            ),
            Err(ProtocolError::ToolCallLimitExceeded {
                reason: "max_total_arguments_bytes",
                limit: 15,
            })
        );
        Ok(())
    }
}
