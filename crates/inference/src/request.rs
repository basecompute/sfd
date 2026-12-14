//! Requests as callers build them: only from labelled parts (see [`crate::content`]).

use serde::{Deserialize, Serialize};
use sfd_contracts::Classification;
use std::collections::BTreeSet;
use std::fmt;

use crate::capability::Capability;
use crate::content::{
    AssistantTurn, ContentPart, Message, OutputSchema, ToolDefinition, ToolResult,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Urgent,
    Interactive,
    Background,
}

impl Priority {
    pub const ALL: [Priority; 3] = [
        Priority::Urgent,
        Priority::Interactive,
        Priority::Background,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Urgent => "urgent",
            Self::Interactive => "interactive",
            Self::Background => "background",
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Urgent => 0,
            Self::Interactive => 1,
            Self::Background => 2,
        }
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Minimal, deterministic-leaning sampling.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Sampling {
    pub temperature: f32,
    /// A fixed seed where the backend supports one (Superfluid: never 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
}

impl Default for Sampling {
    fn default() -> Self {
        Self {
            temperature: 0.0,
            seed: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct GenerateRequest {
    pub(crate) system: Vec<ContentPart>,
    pub(crate) messages: Vec<Message>,
    pub(crate) tools: Vec<ToolDefinition>,
    pub(crate) output_schema: Option<OutputSchema>,
    pub(crate) max_output_tokens: u32,
    pub(crate) sampling: Sampling,
}

impl GenerateRequest {
    pub fn new(max_output_tokens: u32) -> Self {
        Self {
            system: Vec::new(),
            messages: Vec::new(),
            tools: Vec::new(),
            output_schema: None,
            max_output_tokens: max_output_tokens.max(1),
            sampling: Sampling::default(),
        }
    }

    pub fn system(mut self, part: ContentPart) -> Self {
        self.system.push(part);
        self
    }

    pub fn user(mut self, parts: Vec<ContentPart>) -> Self {
        self.messages.push(Message::User(parts));
        self
    }

    pub fn assistant(mut self, turn: AssistantTurn) -> Self {
        self.messages.push(Message::Assistant(turn));
        self
    }

    pub fn tool_results(mut self, results: Vec<ToolResult>) -> Self {
        self.messages.push(Message::ToolResults(results));
        self
    }

    pub fn message(mut self, m: Message) -> Self {
        self.messages.push(m);
        self
    }

    pub fn tool(mut self, t: ToolDefinition) -> Self {
        self.tools.push(t);
        self
    }

    pub fn structured_output(mut self, schema: OutputSchema) -> Self {
        self.output_schema = Some(schema);
        self
    }

    pub fn sampling(mut self, s: Sampling) -> Self {
        self.sampling = s;
        self
    }

    pub fn max_output_tokens(&self) -> u32 {
        self.max_output_tokens
    }
    pub fn messages(&self) -> &[Message] {
        &self.messages
    }
    pub fn system_parts(&self) -> &[ContentPart] {
        &self.system
    }
    pub fn tools(&self) -> &[ToolDefinition] {
        &self.tools
    }
    pub fn output_schema(&self) -> Option<&OutputSchema> {
        self.output_schema.as_ref()
    }

    /// Every content part (system, messages, tool results), in order.
    pub fn parts(&self) -> Vec<&ContentPart> {
        let mut out: Vec<&ContentPart> = self.system.iter().collect();
        for m in &self.messages {
            match m {
                Message::User(p) => out.extend(p.iter()),
                Message::Assistant(t) => out.extend(t.parts.iter()),
                Message::ToolResults(r) => out.extend(r.iter().map(|r| &r.part)),
            }
        }
        out
    }

    pub fn classification(&self) -> Classification {
        let mut labels: Vec<Classification> =
            self.parts().iter().map(|p| p.classification()).collect();
        for m in &self.messages {
            if let Message::Assistant(t) = m
                && !t.tool_calls.is_empty()
            {
                labels.push(t.tool_call_classification);
            }
        }
        labels.extend(self.tools.iter().map(|t| t.classification()));
        labels.extend(self.output_schema.iter().map(|s| s.classification()));
        Classification::join_all(labels)
    }

    /// Capabilities this request needs beyond the role's.
    pub fn required_capabilities(&self) -> BTreeSet<Capability> {
        let mut c = BTreeSet::from([Capability::Generation]);
        if self.output_schema.is_some() {
            c.insert(Capability::StructuredOutput);
        }
        let has_tool_history = self.messages.iter().any(|m| match m {
            Message::Assistant(t) => !t.tool_calls.is_empty(),
            Message::ToolResults(_) => true,
            Message::User(_) => false,
        });
        if !self.tools.is_empty() || has_tool_history {
            c.insert(Capability::ToolCalling);
        }
        c
    }

    /// Total bytes of everything sent (for estimation and records).
    pub fn payload_bytes(&self) -> usize {
        let mut n: usize = self.parts().iter().map(|p| p.byte_len()).sum();
        for m in &self.messages {
            if let Message::Assistant(t) = m {
                n += t
                    .tool_calls
                    .iter()
                    .map(|c| c.name().len() + c.arguments().to_string().len())
                    .sum::<usize>();
            }
        }
        n += self.tools.iter().map(|t| t.byte_len()).sum::<usize>();
        n += self.output_schema.as_ref().map_or(0, |s| s.byte_len());
        n
    }

    pub(crate) fn message_count(&self) -> usize {
        self.messages.len() + usize::from(!self.system.is_empty())
    }
}

/// An embedding request: one vector per input part.
#[derive(Debug, Clone, PartialEq)]
pub struct EmbedRequest {
    pub(crate) inputs: Vec<ContentPart>,
}

impl EmbedRequest {
    pub fn new(inputs: Vec<ContentPart>) -> Self {
        let inputs = inputs.into_iter().map(mark_essential).collect();
        Self { inputs }
    }

    pub fn inputs(&self) -> &[ContentPart] {
        &self.inputs
    }

    pub fn classification(&self) -> Classification {
        Classification::join_all(self.inputs.iter().map(|p| p.classification()))
    }

    pub fn payload_bytes(&self) -> usize {
        self.inputs.iter().map(|p| p.byte_len()).sum()
    }
}

/// A rerank request: score `documents` against `query`.
#[derive(Debug, Clone, PartialEq)]
pub struct RerankRequest {
    pub(crate) query: ContentPart,
    pub(crate) documents: Vec<ContentPart>,
    pub(crate) top_n: Option<u32>,
}

impl RerankRequest {
    pub fn new(query: ContentPart, documents: Vec<ContentPart>, top_n: Option<u32>) -> Self {
        Self {
            query: mark_essential(query),
            documents: documents.into_iter().map(mark_essential).collect(),
            top_n,
        }
    }

    pub fn query(&self) -> &ContentPart {
        &self.query
    }

    pub fn documents(&self) -> &[ContentPart] {
        &self.documents
    }

    pub fn top_n(&self) -> Option<u32> {
        self.top_n
    }

    pub fn classification(&self) -> Classification {
        Classification::join_all(
            std::iter::once(self.query.classification())
                .chain(self.documents.iter().map(|p| p.classification())),
        )
    }

    pub fn payload_bytes(&self) -> usize {
        self.query.byte_len() + self.documents.iter().map(|p| p.byte_len()).sum::<usize>()
    }
}

fn mark_essential(mut p: ContentPart) -> ContentPart {
    p.set_essential();
    p
}
