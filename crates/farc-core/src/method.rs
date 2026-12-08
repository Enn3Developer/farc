use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{FarcError, Result};

/// A single codec stage inside a FreeArc method chain, e.g. `srep:m3f:a2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecSpec {
    pub name: String,
    pub params: Vec<String>,
}

impl CodecSpec {
    pub fn new(name: impl Into<String>, params: Vec<String>) -> Self {
        Self {
            name: name.into(),
            params,
        }
    }
}

impl fmt::Display for CodecSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        for param in &self.params {
            write!(f, ":{param}")?;
        }
        Ok(())
    }
}

/// Ordered compression pipeline as encoded in FreeArc headers, e.g.
/// `xtool:mpreflate+srep:m3f:a2+lolz:dtb1`.
///
/// Compression runs left-to-right; decompression runs right-to-left.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodChain {
    pub stages: Vec<CodecSpec>,
}

impl MethodChain {
    /// Parse a FreeArc method chain string (e.g. `srep:m3f+lolz:dtb1` or `4x4:b64mb:lzma`).
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(FarcError::InvalidMethodChain {
                input: input.to_string(),
                reason: "method chain cannot be empty".to_string(),
            });
        }

        let mut stages = Vec::new();
        for raw_stage in trimmed.split('+') {
            let stage = raw_stage.trim();
            if stage.is_empty() {
                return Err(FarcError::InvalidMethodChain {
                    input: input.to_string(),
                    reason: "empty stage between '+' delimiters".to_string(),
                });
            }

            let mut parts = stage.split(':');
            let name = parts.next().unwrap_or_default().trim();
            if name.is_empty() {
                return Err(FarcError::InvalidMethodChain {
                    input: input.to_string(),
                    reason: format!("missing codec name in stage '{stage}'"),
                });
            }

            let params = parts
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();

            stages.push(CodecSpec {
                name: name.to_string(),
                params,
            });
        }

        Ok(Self { stages })
    }

    /// Returns the stages in decompression order (reverse of compression order).
    pub fn decompression_order(&self) -> impl Iterator<Item = &CodecSpec> {
        self.stages.iter().rev()
    }
}

impl fmt::Display for MethodChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, stage) in self.stages.iter().enumerate() {
            if idx > 0 {
                f.write_str("+")?;
            }
            write!(f, "{stage}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_repack_method_chain() {
        let chain = MethodChain::parse("xtool:mpreflate:c32mb+srep:m3f:a2+lolz:dtb1").unwrap();
        assert_eq!(chain.stages.len(), 3);
        assert_eq!(chain.stages[0].name, "xtool");
        assert_eq!(chain.stages[0].params, vec!["mpreflate", "c32mb"]);
        assert_eq!(chain.stages[1].name, "srep");
        assert_eq!(chain.stages[1].params, vec!["m3f", "a2"]);
        assert_eq!(chain.stages[2].name, "lolz");
        assert_eq!(chain.stages[2].params, vec!["dtb1"]);

        let decomp: Vec<&str> = chain.decompression_order().map(|s| s.name.as_str()).collect();
        assert_eq!(decomp, vec!["lolz", "srep", "xtool"]);
        assert_eq!(chain.to_string(), "xtool:mpreflate:c32mb+srep:m3f:a2+lolz:dtb1");
    }

    #[test]
    fn rejects_empty_or_malformed_chain() {
        assert!(MethodChain::parse("").is_err());
        assert!(MethodChain::parse("srep++lolz").is_err());
        assert!(MethodChain::parse(":param").is_err());
    }
}
