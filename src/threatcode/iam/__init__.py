"""Static model of AWS IAM policies.

``policy`` parses policy documents into immutable values, ``match`` compares
wildcard patterns without regular expressions and classifies resource
patterns, and ``evaluate`` works out what a role must and may be allowed to
do. See ``evaluate`` for the contract and ``DECLINED`` for what is not modeled.

The questions a caller asks are ``decide``, ``grants``, ``trust`` and
``pass_role``. Each takes ``Premises`` (what is known and what may be assumed
about references) and a ``StepBudget`` (how much work the question may cost),
and each answer says which statement and which resource pattern it rests on.
``propose_assumptions`` says what would have to be assumed for a pattern to
match an ARN, and ``decide`` takes the account of the resource, so that a rule
for one account does not answer for two.
``classify_resource`` says what a resource pattern is as it is written, and tells
a pattern that is one reference to a node from one that merely holds such a
reference.
"""

from __future__ import annotations

from threatcode.iam.evaluate import (
    DECLINED,
    AnonymousCaller,
    Assumption,
    Binding,
    Caller,
    Certainty,
    Decision,
    Grant,
    PassRoleDecision,
    PolicySet,
    PolicySlot,
    Premises,
    RoleCaller,
    ServiceCaller,
    StatementRef,
    TrustDecision,
    decide,
    grants,
    pass_role,
    propose_assumptions,
    trust,
)
from threatcode.iam.match import (
    MATCH_STEP_BUDGET,
    QUERY_STEP_BUDGET,
    MatchLimitError,
    ResourceScope,
    ScopeKind,
    StepBudget,
    Tri,
    action_covers,
    actions_overlap,
    arn_covers,
    arn_wildcard_crosses_colon,
    arns_overlap,
    classify_resource,
    has_wildcard,
    match_action,
    match_arn,
    texts_equal,
)
from threatcode.iam.policy import (
    MAX_DOCUMENT_CHARS,
    MAX_PATTERN_LENGTH,
    MAX_POLICIES,
    MAX_STATEMENTS,
    MAX_VALUES,
    ConditionClause,
    Effect,
    Known,
    OpaquePolicy,
    Policy,
    PolicyDocument,
    PolicyLimitError,
    PolicyParseError,
    PolicyValue,
    Principal,
    PrincipalKind,
    Segment,
    Statement,
    Unresolved,
    load_policy,
    parse_policy,
)

__all__ = [
    "DECLINED",
    "MATCH_STEP_BUDGET",
    "MAX_DOCUMENT_CHARS",
    "MAX_PATTERN_LENGTH",
    "MAX_POLICIES",
    "MAX_STATEMENTS",
    "MAX_VALUES",
    "QUERY_STEP_BUDGET",
    "AnonymousCaller",
    "Assumption",
    "Binding",
    "Caller",
    "Certainty",
    "ConditionClause",
    "Decision",
    "Effect",
    "Grant",
    "Known",
    "MatchLimitError",
    "OpaquePolicy",
    "PassRoleDecision",
    "Policy",
    "PolicyDocument",
    "PolicyLimitError",
    "PolicyParseError",
    "PolicySet",
    "PolicySlot",
    "PolicyValue",
    "Premises",
    "Principal",
    "PrincipalKind",
    "ResourceScope",
    "RoleCaller",
    "ScopeKind",
    "Segment",
    "ServiceCaller",
    "Statement",
    "StatementRef",
    "StepBudget",
    "Tri",
    "TrustDecision",
    "Unresolved",
    "action_covers",
    "actions_overlap",
    "arn_covers",
    "arn_wildcard_crosses_colon",
    "arns_overlap",
    "classify_resource",
    "decide",
    "grants",
    "has_wildcard",
    "load_policy",
    "match_action",
    "match_arn",
    "parse_policy",
    "pass_role",
    "propose_assumptions",
    "texts_equal",
    "trust",
]
