//! Labelled request content.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::conventions::ClassificationLowered;
use sfd_contracts::{AttemptId, Classification, EntityRef, EvidenceId, ObservationId, PackId};
use std::fmt;
use std::sync::Arc;

/// Where a part came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PartSource {
    Evidence {
        evidence_id: EvidenceId,
    },
    EntityState {
        entity: EntityRef,
    },
    DetectorSignal {
        observation_id: ObservationId,
    },
    StaticPrompt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pack: Option<PackId>,
        name: String,
    },
    ToolResult {
        tool: String,
        call_id: String,
    },
    ModelOutput {
        attempt_id: AttemptId,
    },
}

impl PartSource {
    /// Stable kind name, used by projection allowlists.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Evidence { .. } => "evidence",
            Self::EntityState { .. } => "entity_state",
            Self::DetectorSignal { .. } => "detector_signal",
            Self::StaticPrompt { .. } => "static_prompt",
            Self::ToolResult { .. } => "tool_result",
            Self::ModelOutput { .. } => "model_output",
        }
    }

    pub fn evidence_id(&self) -> Option<&EvidenceId> {
        match self {
            Self::Evidence { evidence_id } => Some(evidence_id),
            _ => None,
        }
    }

    pub fn static_prompt(name: impl Into<String>) -> Self {
        Self::StaticPrompt {
            pack: None,
            name: name.into(),
        }
    }
}

#[derive(Clone, PartialEq)]
pub enum PartBody {
    Text(String),
    Fields(Map<String, Value>),
}

/// One labelled piece of request content.
#[derive(Clone, PartialEq)]
pub struct ContentPart {
    body: PartBody,
    classification: Classification,
    source: PartSource,
    essential: bool,
}

impl fmt::Debug for ContentPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentPart")
            .field("classification", &self.classification)
            .field("source", &self.source)
            .field("essential", &self.essential)
            .field("bytes", &self.byte_len())
            .finish_non_exhaustive()
    }
}

impl ContentPart {
    /// A text part.
    pub fn text(
        text: impl Into<String>,
        classification: Classification,
        source: PartSource,
    ) -> Self {
        Self {
            body: PartBody::Text(text.into()),
            classification,
            source,
            essential: true,
        }
    }

    /// A structured part (rendered as canonical JSON).
    pub fn fields(
        fields: Map<String, Value>,
        classification: Classification,
        source: PartSource,
    ) -> Self {
        Self {
            body: PartBody::Fields(fields),
            classification,
            source,
            essential: true,
        }
    }

    pub fn droppable(mut self) -> Self {
        self.essential = false;
        self
    }

    /// Raises the classification (spec 6.0: processors may raise, never lower).
    pub fn raise_classification(
        mut self,
        to: Classification,
    ) -> Result<Self, ClassificationLowered> {
        self.classification = self.classification.raise_to(to)?;
        Ok(self)
    }

    pub(crate) fn set_essential(&mut self) {
        self.essential = true;
    }

    pub fn classification(&self) -> Classification {
        self.classification
    }

    pub fn source(&self) -> &PartSource {
        &self.source
    }

    pub fn is_essential(&self) -> bool {
        self.essential
    }

    pub fn body(&self) -> &PartBody {
        &self.body
    }

    /// The text that is sent: the text itself, or canonical JSON of the fields.
    pub fn render(&self) -> String {
        match &self.body {
            PartBody::Text(t) => t.clone(),
            PartBody::Fields(m) => canonical_json(&Value::Object(m.clone())),
        }
    }

    pub fn byte_len(&self) -> usize {
        match &self.body {
            PartBody::Text(t) => t.len(),
            PartBody::Fields(m) => canonical_json(&Value::Object(m.clone())).len(),
        }
    }

    /// Applies a projection's field list.
    pub(crate) fn projected(&self, keep: &[String], result: Classification) -> Option<Self> {
        let PartBody::Fields(m) = &self.body else {
            return None;
        };
        let kept: Map<String, Value> = m
            .iter()
            .filter(|(k, _)| keep.iter().any(|f| f == *k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Some(Self {
            body: PartBody::Fields(kept),
            classification: result,
            source: self.source.clone(),
            essential: self.essential,
        })
    }
}

/// A tool call returned by a model.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    id: String,
    name: String,
    arguments: Value,
}

impl fmt::Debug for ToolCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolCall")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl ToolCall {
    pub(crate) fn new(id: impl Into<String>, name: impl Into<String>, arguments: Value) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            arguments,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The arguments (model output: untrusted, classified as the response).
    pub fn arguments(&self) -> &Value {
        &self.arguments
    }
}

/// An assistant turn sent back as history.
#[derive(Debug, Clone, PartialEq)]
pub struct AssistantTurn {
    pub(crate) parts: Vec<ContentPart>,
    pub(crate) tool_calls: Vec<ToolCall>,
    pub(crate) tool_call_classification: Classification,
    pub(crate) attempt_id: Option<AttemptId>,
}

impl AssistantTurn {
    pub fn from_parts(parts: Vec<ContentPart>) -> Self {
        Self {
            parts,
            tool_calls: Vec::new(),
            tool_call_classification: Classification::Public,
            attempt_id: None,
        }
    }

    /// The turn a completed generation produced.
    pub fn from_generation(g: &crate::provider::Generation) -> Self {
        let source = PartSource::ModelOutput {
            attempt_id: g.attempt_id.clone(),
        };
        let parts = if g.text.is_empty() {
            Vec::new()
        } else {
            vec![ContentPart::text(g.text.clone(), g.classification, source)]
        };
        Self {
            parts,
            tool_calls: g.tool_calls.clone(),
            tool_call_classification: g.classification,
            attempt_id: Some(g.attempt_id.clone()),
        }
    }

    pub fn parts(&self) -> &[ContentPart] {
        &self.parts
    }

    pub fn tool_calls(&self) -> &[ToolCall] {
        &self.tool_calls
    }
}

/// The result of a host-executed tool, answering one tool call.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolResult {
    pub(crate) call_id: String,
    pub(crate) part: ContentPart,
    pub(crate) is_error: bool,
}

impl ToolResult {
    pub fn new(call: &ToolCall, mut part: ContentPart, is_error: bool) -> Self {
        part.essential = true;
        Self {
            call_id: call.id.clone(),
            part,
            is_error,
        }
    }

    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    pub fn part(&self) -> &ContentPart {
        &self.part
    }

    pub fn is_error(&self) -> bool {
        self.is_error
    }
}

/// One conversation message.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    User(Vec<ContentPart>),
    Assistant(AssistantTurn),
    ToolResults(Vec<ToolResult>),
}

/// Why a tool definition or output schema was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what}: {reason}")]
pub struct DefinitionError {
    pub what: String,
    pub reason: String,
}

fn compile_schema(
    what: &str,
    schema: &Value,
) -> Result<Arc<jsonschema::Validator>, DefinitionError> {
    if !schema.is_object() {
        return Err(DefinitionError {
            what: what.to_owned(),
            reason: "the schema must be a JSON object".into(),
        });
    }
    jsonschema::validator_for(schema)
        .map(Arc::new)
        .map_err(|e| DefinitionError {
            what: what.to_owned(),
            reason: format!(
                "the schema does not compile ({} at {})",
                e.kind().keyword(),
                e.schema_path().as_str()
            ),
        })
}

fn check_tool_name(name: &str) -> Result<(), DefinitionError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(DefinitionError {
            what: format!("tool {name:?}"),
            reason: "name must be 1-64 characters of [A-Za-z0-9_-]".into(),
        })
    }
}

/// A tool offered to the model.
#[derive(Clone)]
pub struct ToolDefinition {
    name: String,
    description: String,
    parameters: Value,
    classification: Classification,
    validator: Arc<jsonschema::Validator>,
}

impl fmt::Debug for ToolDefinition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolDefinition")
            .field("name", &self.name)
            .field("classification", &self.classification)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ToolDefinition {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.description == other.description
            && self.parameters == other.parameters
            && self.classification == other.classification
    }
}

impl ToolDefinition {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        parameters: Value,
        classification: Classification,
    ) -> Result<Self, DefinitionError> {
        let name = name.into();
        check_tool_name(&name)?;
        let validator = compile_schema(&format!("tool {name}"), &parameters)?;
        Ok(Self {
            name,
            description: description.into(),
            parameters,
            classification,
            validator,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn description(&self) -> &str {
        &self.description
    }
    pub fn parameters(&self) -> &Value {
        &self.parameters
    }
    pub fn classification(&self) -> Classification {
        self.classification
    }

    pub(crate) fn byte_len(&self) -> usize {
        self.name.len() + self.description.len() + canonical_json(&self.parameters).len()
    }

    /// Validates call arguments against the parameter schema.
    pub fn check_arguments(&self, args: &Value) -> Result<(), SchemaViolation> {
        first_violation(&self.validator, args)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("violates `{keyword}` at schema location {schema_path:?}")]
pub struct SchemaViolation {
    pub keyword: String,
    pub schema_path: String,
}

fn first_violation(v: &jsonschema::Validator, value: &Value) -> Result<(), SchemaViolation> {
    match v.iter_errors(value).next() {
        None => Ok(()),
        Some(e) => Err(SchemaViolation {
            keyword: e.kind().keyword().to_owned(),
            schema_path: e.schema_path().as_str().to_owned(),
        }),
    }
}

/// A JSON Schema the response must satisfy (structured output).
#[derive(Clone)]
pub struct OutputSchema {
    name: String,
    schema: Value,
    classification: Classification,
    validator: Arc<jsonschema::Validator>,
}

impl fmt::Debug for OutputSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutputSchema")
            .field("name", &self.name)
            .field("classification", &self.classification)
            .finish_non_exhaustive()
    }
}

impl PartialEq for OutputSchema {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.schema == other.schema
            && self.classification == other.classification
    }
}

impl OutputSchema {
    pub fn new(
        name: impl Into<String>,
        schema: Value,
        classification: Classification,
    ) -> Result<Self, DefinitionError> {
        let name = name.into();
        check_tool_name(&name).map_err(|e| DefinitionError {
            what: format!("output schema {name:?}"),
            reason: e.reason,
        })?;
        let validator = compile_schema(&format!("output schema {name}"), &schema)?;
        Ok(Self {
            name,
            schema,
            classification,
            validator,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn schema(&self) -> &Value {
        &self.schema
    }
    pub fn classification(&self) -> Classification {
        self.classification
    }

    pub(crate) fn byte_len(&self) -> usize {
        self.name.len() + canonical_json(&self.schema).len()
    }

    pub fn validate(&self, value: &Value) -> Result<(), SchemaViolation> {
        first_violation(&self.validator, value)
    }
}
