use serde::Deserialize;

/// The runner loss policy declared in a workflow tree's root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunnerLoss {
    pub handling: RunnerLossHandling,
    pub after: Option<RunnerLossAfter>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RunnerLossHandling {
    Keep,
    Abandon,
}

impl RunnerLossHandling {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Abandon => "abandon",
        }
    }
}

/// An authored duration and its equivalent in seconds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunnerLossAfter {
    text: String,
    seconds: u64,
}

impl RunnerLossAfter {
    pub(super) fn parse(text: String) -> Option<Self> {
        let mut chars = text.chars();
        let multiplier = match chars.next_back()? {
            's' => 1,
            'm' => 60,
            'h' => 3_600,
            'd' => 86_400,
            _ => return None,
        };
        let digits = chars.as_str();
        if !(1..=6).contains(&digits.len())
            || digits.starts_with('0')
            || !digits.bytes().all(|digit| digit.is_ascii_digit())
        {
            return None;
        }
        let seconds = digits.parse::<u64>().ok()? * multiplier;
        Some(Self { text, seconds })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn seconds(&self) -> u64 {
        self.seconds
    }
}
