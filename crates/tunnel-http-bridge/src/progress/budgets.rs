use std::time::Duration;

use crate::ConfigError;

/// Starting budget for the first request HEAD.
pub const DEFAULT_FIRST_HEAD_BUDGET: Duration = Duration::from_secs(10);
/// Starting budget for completing a partly received record.
pub const DEFAULT_RECORD_BUDGET: Duration = Duration::from_secs(10);
/// Starting budget for an output-credit stall.
pub const DEFAULT_CREDIT_STALL_BUDGET: Duration = Duration::from_secs(30);
/// Starting budget for FIN after END.
pub const DEFAULT_FIN_AFTER_END_BUDGET: Duration = Duration::from_secs(10);
/// Hard ceiling on every configured progress budget.
pub const MAX_PROGRESS_BUDGET: Duration = Duration::from_secs(10 * 60);

/// Which progress budget expired.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ProgressKind {
    FirstHead,
    Record,
    CreditStall,
    FinAfterEnd,
}

impl ProgressKind {
    /// Closed diagnostic label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirstHead => "first_head",
            Self::Record => "record",
            Self::CreditStall => "credit_stall",
            Self::FinAfterEnd => "fin_after_end",
        }
    }
}

/// The four transport progress budgets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgressBudgets {
    first_head: Duration,
    record: Duration,
    credit_stall: Duration,
    fin_after_end: Duration,
}

impl Default for ProgressBudgets {
    fn default() -> Self {
        Self {
            first_head: DEFAULT_FIRST_HEAD_BUDGET,
            record: DEFAULT_RECORD_BUDGET,
            credit_stall: DEFAULT_CREDIT_STALL_BUDGET,
            fin_after_end: DEFAULT_FIN_AFTER_END_BUDGET,
        }
    }
}

const fn checked(budget: Duration) -> Result<Duration, ConfigError> {
    if budget.is_zero() || budget.as_nanos() > MAX_PROGRESS_BUDGET.as_nanos() {
        Err(ConfigError::ProgressBudget)
    } else {
        Ok(budget)
    }
}

impl ProgressBudgets {
    /// # Errors
    /// [`ConfigError::ProgressBudget`] for zero or above the ceiling.
    pub const fn with_first_head(self, budget: Duration) -> Result<Self, ConfigError> {
        match checked(budget) {
            Ok(first_head) => Ok(Self { first_head, ..self }),
            Err(error) => Err(error),
        }
    }

    /// # Errors
    /// [`ConfigError::ProgressBudget`] for zero or above the ceiling.
    pub const fn with_record(self, budget: Duration) -> Result<Self, ConfigError> {
        match checked(budget) {
            Ok(record) => Ok(Self { record, ..self }),
            Err(error) => Err(error),
        }
    }

    /// # Errors
    /// [`ConfigError::ProgressBudget`] for zero or above the ceiling.
    pub const fn with_credit_stall(self, budget: Duration) -> Result<Self, ConfigError> {
        match checked(budget) {
            Ok(credit_stall) => Ok(Self {
                credit_stall,
                ..self
            }),
            Err(error) => Err(error),
        }
    }

    /// # Errors
    /// [`ConfigError::ProgressBudget`] for zero or above the ceiling.
    pub const fn with_fin_after_end(self, budget: Duration) -> Result<Self, ConfigError> {
        match checked(budget) {
            Ok(fin_after_end) => Ok(Self {
                fin_after_end,
                ..self
            }),
            Err(error) => Err(error),
        }
    }

    #[must_use]
    pub const fn get(&self, kind: ProgressKind) -> Duration {
        match kind {
            ProgressKind::FirstHead => self.first_head,
            ProgressKind::Record => self.record,
            ProgressKind::CreditStall => self.credit_stall,
            ProgressKind::FinAfterEnd => self.fin_after_end,
        }
    }
}
