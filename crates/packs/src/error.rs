//! Load, validation and compilation errors.

use std::fmt;

use serde::Serialize;

/// The class of a problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Io,
    /// An unsafe or disallowed path: symlink, `..`, hidden file, unknown directory or file type.
    Path,
    Limit,
    Syntax,
    Schema,
    Invalid,
    Reference,
    Incompatible,
    Conflict,
}

/// One problem, with where it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackError {
    pub kind: ErrorKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    pub message: String,
}

impl PackError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            pack: None,
            file: None,
            path: None,
            line: None,
            column: None,
            message: message.into(),
        }
    }

    pub fn with_kind(mut self, kind: ErrorKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn in_file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(file.into());
        self
    }

    pub fn at(mut self, path: impl Into<String>) -> Self {
        let p = path.into();
        if !p.is_empty() && p != "." {
            self.path = Some(p);
        }
        self
    }

    pub fn at_line(mut self, line: usize, column: usize) -> Self {
        self.line = Some(line);
        self.column = Some(column);
        self
    }

    pub fn for_pack(mut self, pack: impl Into<String>) -> Self {
        if self.pack.is_none() {
            self.pack = Some(pack.into());
        }
        self
    }
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(p) = &self.pack {
            write!(f, "pack {p}: ")?;
        }
        if let Some(file) = &self.file {
            write!(f, "{file}")?;
            if let (Some(l), Some(c)) = (self.line, self.column) {
                write!(f, ":{l}:{c}")?;
            }
            if let Some(p) = &self.path {
                write!(f, " at `{p}`")?;
            }
            write!(f, ": ")?;
        } else if let Some(p) = &self.path {
            write!(f, "at `{p}`: ")?;
        }
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for PackError {}

/// Several problems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct PackErrors(pub Vec<PackError>);

impl PackErrors {
    pub fn one(e: PackError) -> Self {
        Self(vec![e])
    }

    pub fn iter(&self) -> std::slice::Iter<'_, PackError> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if any error is of `kind`.
    pub fn has(&self, kind: ErrorKind) -> bool {
        self.0.iter().any(|e| e.kind == kind)
    }
}

impl fmt::Display for PackErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, e) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{e}")?;
        }
        Ok(())
    }
}

impl std::error::Error for PackErrors {}

impl From<PackError> for PackErrors {
    fn from(e: PackError) -> Self {
        Self::one(e)
    }
}

/// Collects errors for one file.
#[derive(Debug, Default)]
pub(crate) struct Diag {
    pub errors: Vec<PackError>,
}

impl Diag {
    pub fn err(&mut self, kind: ErrorKind, file: &str, path: &str, msg: impl Into<String>) {
        self.errors
            .push(PackError::new(kind, msg).in_file(file).at(path));
    }

    pub fn finish(self, pack: &str) -> Result<(), PackErrors> {
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(PackErrors(
                self.errors.into_iter().map(|e| e.for_pack(pack)).collect(),
            ))
        }
    }
}
