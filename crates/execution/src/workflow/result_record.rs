use std::collections::VecDeque;

use serde::Serialize;

use super::result_validation::ResultRejectionReason;

const MAX_RESULT_EVENTS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ResultReturned {
    NoResult,
    Malformed,
    SchemaRejected,
    TooLarge,
    Accepted,
}

impl From<ResultRejectionReason> for ResultReturned {
    fn from(reason: ResultRejectionReason) -> Self {
        match reason {
            ResultRejectionReason::TooLarge => Self::TooLarge,
            ResultRejectionReason::Schema => Self::SchemaRejected,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ResultEvent {
    Asked,
    Corrected,
    Truncated,
    #[serde(untagged)]
    Returned(ResultReturned),
}

#[derive(Clone, Debug, Default)]
pub(super) struct ResultEvents {
    entries: VecDeque<ResultEvent>,
    returned: Option<ResultReturned>,
}

impl ResultEvents {
    pub(super) fn push(&mut self, event: ResultEvent) {
        if let ResultEvent::Returned(kind) = event
            && self.returned != Some(ResultReturned::Accepted)
        {
            self.returned = Some(kind);
        }
        if self.entries.len() == MAX_RESULT_EVENTS {
            // On the first overflow the marker replaces the oldest entry. On later
            // overflows this removes the previous marker and the oldest remaining entry.
            self.entries.pop_front();
            self.entries.pop_front();
            self.entries.push_front(ResultEvent::Truncated);
        }
        self.entries.push_back(event);
    }

    pub(super) fn returned(&self) -> Option<ResultReturned> {
        self.returned
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ResultDisposition {
    NotObserved,
    #[serde(untagged)]
    Returned(ResultReturned),
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ResultEndReason {
    Accepted,
    AskLimitReached,
    CorrectionLimitReached,
    NotAsked,
    Interrupted,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ResultRecord {
    schema_version: u8,
    disposition: ResultDisposition,
    reason: ResultEndReason,
    asks: u32,
    corrections: u32,
    events: VecDeque<ResultEvent>,
}

impl ResultRecord {
    pub(super) fn new(
        events: ResultEvents,
        asks: u32,
        corrections: u32,
        missing_result_reason: Option<ResultEndReason>,
    ) -> Self {
        let returned = events.returned();
        let reason = if returned == Some(ResultReturned::Accepted) {
            ResultEndReason::Accepted
        } else {
            missing_result_reason.unwrap_or(ResultEndReason::Interrupted)
        };
        Self {
            schema_version: 1,
            disposition: returned
                .map_or(ResultDisposition::NotObserved, ResultDisposition::Returned),
            reason,
            asks,
            corrections,
            events: events.entries,
        }
    }
}
