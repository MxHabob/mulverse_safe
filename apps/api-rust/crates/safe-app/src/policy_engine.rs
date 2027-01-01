use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyVerdict {
    Allow,
    Review,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    Contains,
    InList,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    pub op: ConditionOp,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScorecardBin {
    pub condition: Condition,
    pub points: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionTreeNode {
    Branch {
        condition: Condition,
        #[serde(rename = "then")]
        then_branch: Box<DecisionTreeNode>,
        #[serde(rename = "else")]
        else_branch: Box<DecisionTreeNode>,
    },
    Leaf {
        verdict: PolicyVerdict,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionTableRow {
    pub conditions: Vec<Condition>,
    pub verdict: PolicyVerdict,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum PolicyStrategy {
    RuleSet {
        #[serde(default)]
        match_all: bool,
        conditions: Vec<Condition>,
        verdict: PolicyVerdict,
    },
    Scorecard {
        bins: Vec<ScorecardBin>,
        review_threshold: i32,
        block_threshold: i32,
    },
    DecisionTree {
        root: DecisionTreeNode,
    },
    DecisionTable {
        rows: Vec<DecisionTableRow>,
        default_verdict: PolicyVerdict,
    },
    ListMatch {
        field: String,
        entries: HashSet<String>,
        verdict: PolicyVerdict,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDocument {
    pub id: String,
    pub name: String,
    pub version: u32,
    #[serde(flatten)]
    pub strategy: PolicyStrategy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub policy_id: String,
    pub verdict: PolicyVerdict,
    pub score: i32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoricalEvent {
    pub id: String,
    pub features: BTreeMap<String, Value>,
    #[serde(default)]
    pub confirmed_malicious: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BacktestSummary {
    pub policy_id: String,
    pub total_events: usize,
    pub allow_count: usize,
    pub review_count: usize,
    pub block_count: usize,
    pub caught_malicious: usize,
    pub false_positives: usize,
    pub precision: f64,
}

fn eval_condition(features: &BTreeMap<String, Value>, cond: &Condition) -> bool {
    let Some(actual) = features.get(&cond.field) else {
        return false;
    };
    match cond.op {
        ConditionOp::Eq => actual == &cond.value,
        ConditionOp::Neq => actual != &cond.value,
        ConditionOp::Gt => actual
            .as_f64()
            .zip(cond.value.as_f64())
            .is_some_and(|(a, b)| a > b),
        ConditionOp::Gte => actual
            .as_f64()
            .zip(cond.value.as_f64())
            .is_some_and(|(a, b)| a >= b),
        ConditionOp::Lt => actual
            .as_f64()
            .zip(cond.value.as_f64())
            .is_some_and(|(a, b)| a < b),
        ConditionOp::Lte => actual
            .as_f64()
            .zip(cond.value.as_f64())
            .is_some_and(|(a, b)| a <= b),
        ConditionOp::Contains => actual
            .as_str()
            .zip(cond.value.as_str())
            .is_some_and(|(a, b)| a.to_lowercase().contains(&b.to_lowercase())),
        ConditionOp::InList => cond
            .value
            .as_array()
            .is_some_and(|arr| arr.iter().any(|item| item == actual)),
    }
}

const MAX_TREE_DEPTH: usize = 64;

fn eval_tree(
    node: &DecisionTreeNode,
    features: &BTreeMap<String, Value>,
    depth: usize,
) -> (PolicyVerdict, String) {
    if depth >= MAX_TREE_DEPTH {
        return (
            PolicyVerdict::Review,
            "DecisionTree exceeded maximum depth".into(),
        );
    }
    match node {
        DecisionTreeNode::Leaf { verdict, reason } => (*verdict, reason.clone()),
        DecisionTreeNode::Branch {
            condition,
            then_branch,
            else_branch,
        } => {
            if eval_condition(features, condition) {
                eval_tree(then_branch, features, depth + 1)
            } else {
                eval_tree(else_branch, features, depth + 1)
            }
        }
    }
}

pub fn evaluate_policy(
    policy: &PolicyDocument,
    features: &BTreeMap<String, Value>,
) -> PolicyEvaluation {
    match &policy.strategy {
        PolicyStrategy::RuleSet {
            match_all,
            conditions,
            verdict,
        } => {
            let hit = if *match_all {
                !conditions.is_empty() && conditions.iter().all(|c| eval_condition(features, c))
            } else {
                conditions.iter().any(|c| eval_condition(features, c))
            };
            PolicyEvaluation {
                policy_id: policy.id.clone(),
                verdict: if hit { *verdict } else { PolicyVerdict::Allow },
                score: if hit { 100 } else { 0 },
                reason: if hit {
                    "RuleSet conditions matched".into()
                } else {
                    "RuleSet conditions did not match".into()
                },
            }
        }
        PolicyStrategy::Scorecard {
            bins,
            review_threshold,
            block_threshold,
        } => {
            let score: i32 = bins
                .iter()
                .filter(|b| eval_condition(features, &b.condition))
                .map(|b| b.points)
                .sum();
            let verdict = if score >= *block_threshold {
                PolicyVerdict::Block
            } else if score >= *review_threshold {
                PolicyVerdict::Review
            } else {
                PolicyVerdict::Allow
            };
            PolicyEvaluation {
                policy_id: policy.id.clone(),
                verdict,
                score,
                reason: format!("Scorecard total {score}"),
            }
        }
        PolicyStrategy::DecisionTree { root } => {
            let (verdict, reason) = eval_tree(root, features, 0);
            PolicyEvaluation {
                policy_id: policy.id.clone(),
                verdict,
                score: match verdict {
                    PolicyVerdict::Allow => 0,
                    PolicyVerdict::Review => 50,
                    PolicyVerdict::Block => 100,
                },
                reason,
            }
        }
        PolicyStrategy::DecisionTable {
            rows,
            default_verdict,
        } => {
            for row in rows {
                if !row.conditions.is_empty()
                    && row.conditions.iter().all(|c| eval_condition(features, c))
                {
                    return PolicyEvaluation {
                        policy_id: policy.id.clone(),
                        verdict: row.verdict,
                        score: match row.verdict {
                            PolicyVerdict::Allow => 0,
                            PolicyVerdict::Review => 50,
                            PolicyVerdict::Block => 100,
                        },
                        reason: row.reason.clone(),
                    };
                }
            }
            PolicyEvaluation {
                policy_id: policy.id.clone(),
                verdict: *default_verdict,
                score: 0,
                reason: "DecisionTable default verdict".into(),
            }
        }
        PolicyStrategy::ListMatch {
            field,
            entries,
            verdict,
        } => {
            let hit = features
                .get(field)
                .and_then(|v| v.as_str())
                .is_some_and(|s| entries.contains(s));
            PolicyEvaluation {
                policy_id: policy.id.clone(),
                verdict: if hit { *verdict } else { PolicyVerdict::Allow },
                score: if hit { 100 } else { 0 },
                reason: if hit {
                    format!("ListMatch hit on {field}")
                } else {
                    "ListMatch miss".into()
                },
            }
        }
    }
}

/// Evaluates a candidate policy against historical events before activation.
pub fn backtest_policy(policy: &PolicyDocument, events: &[HistoricalEvent]) -> BacktestSummary {
    let mut allow_count = 0usize;
    let mut review_count = 0usize;
    let mut block_count = 0usize;
    let mut caught_malicious = 0usize;
    let mut false_positives = 0usize;

    for ev in events {
        let eval = evaluate_policy(policy, &ev.features);
        match eval.verdict {
            PolicyVerdict::Allow => allow_count += 1,
            PolicyVerdict::Review => review_count += 1,
            PolicyVerdict::Block => block_count += 1,
        }
        if eval.verdict != PolicyVerdict::Allow {
            match ev.confirmed_malicious {
                Some(true) => caught_malicious += 1,
                Some(false) => false_positives += 1,
                None => {}
            }
        }
    }

    let flagged_labeled = caught_malicious + false_positives;
    let precision = if flagged_labeled == 0 {
        1.0
    } else {
        caught_malicious as f64 / flagged_labeled as f64
    };

    BacktestSummary {
        policy_id: policy.id.clone(),
        total_events: events.len(),
        allow_count,
        review_count,
        block_count,
        caught_malicious,
        false_positives,
        precision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evaluates_scorecard_and_backtest_sandbox() {
        let policy = PolicyDocument {
            id: "soc-scorecard-1".into(),
            name: "Outbound Risk Scorecard".into(),
            version: 1,
            strategy: PolicyStrategy::Scorecard {
                bins: vec![
                    ScorecardBin {
                        condition: Condition {
                            field: "destination_port".into(),
                            op: ConditionOp::InList,
                            value: json!([4444, 31337]),
                        },
                        points: 60,
                    },
                    ScorecardBin {
                        condition: Condition {
                            field: "bytes_out".into(),
                            op: ConditionOp::Gte,
                            value: json!(1_000_000),
                        },
                        points: 40,
                    },
                ],
                review_threshold: 50,
                block_threshold: 90,
            },
        };

        let events = vec![
            HistoricalEvent {
                id: "e1".into(),
                features: BTreeMap::from([
                    ("destination_port".into(), json!(4444)),
                    ("bytes_out".into(), json!(2_000_000)),
                ]),
                confirmed_malicious: Some(true),
            },
            HistoricalEvent {
                id: "e2".into(),
                features: BTreeMap::from([
                    ("destination_port".into(), json!(443)),
                    ("bytes_out".into(), json!(1024)),
                ]),
                confirmed_malicious: Some(false),
            },
        ];

        let summary = backtest_policy(&policy, &events);
        assert_eq!(summary.block_count, 1);
        assert_eq!(summary.allow_count, 1);
        assert_eq!(summary.caught_malicious, 1);
        assert_eq!(summary.false_positives, 0);
        assert!((summary.precision - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn evaluates_decision_tree_and_table() {
        let tree = PolicyDocument {
            id: "tree-1".into(),
            name: "Tree".into(),
            version: 1,
            strategy: PolicyStrategy::DecisionTree {
                root: DecisionTreeNode::Branch {
                    condition: Condition {
                        field: "unsigned".into(),
                        op: ConditionOp::Eq,
                        value: json!(true),
                    },
                    then_branch: Box::new(DecisionTreeNode::Leaf {
                        verdict: PolicyVerdict::Block,
                        reason: "Unsigned binary".into(),
                    }),
                    else_branch: Box::new(DecisionTreeNode::Leaf {
                        verdict: PolicyVerdict::Allow,
                        reason: "Signed".into(),
                    }),
                },
            },
        };
        let eval = evaluate_policy(&tree, &BTreeMap::from([("unsigned".into(), json!(true))]));
        assert_eq!(eval.verdict, PolicyVerdict::Block);
    }

    #[test]
    fn decision_table_empty_conditions_never_match_all() {
        let table = PolicyDocument {
            id: "tbl-1".into(),
            name: "Table".into(),
            version: 1,
            strategy: PolicyStrategy::DecisionTable {
                rows: vec![DecisionTableRow {
                    conditions: vec![],
                    verdict: PolicyVerdict::Block,
                    reason: "Empty row must never match".into(),
                }],
                default_verdict: PolicyVerdict::Allow,
            },
        };
        let eval = evaluate_policy(&table, &BTreeMap::new());
        assert_eq!(eval.verdict, PolicyVerdict::Allow);
    }

    #[test]
    fn decision_tree_caps_excessive_recursion_depth() {
        let mut node = DecisionTreeNode::Leaf {
            verdict: PolicyVerdict::Block,
            reason: "deep".into(),
        };
        for _ in 0..70 {
            node = DecisionTreeNode::Branch {
                condition: Condition {
                    field: "flag".into(),
                    op: ConditionOp::Eq,
                    value: json!(true),
                },
                then_branch: Box::new(node),
                else_branch: Box::new(DecisionTreeNode::Leaf {
                    verdict: PolicyVerdict::Allow,
                    reason: "no".into(),
                }),
            };
        }
        let tree = PolicyDocument {
            id: "deep-tree".into(),
            name: "Deep".into(),
            version: 1,
            strategy: PolicyStrategy::DecisionTree { root: node },
        };
        let eval = evaluate_policy(&tree, &BTreeMap::from([("flag".into(), json!(true))]));
        assert_eq!(eval.verdict, PolicyVerdict::Review);
    }
}
