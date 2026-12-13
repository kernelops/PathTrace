"""IAM policy evaluator: decides whether a principal may perform an action on a resource.

Phase S3 (Suneesh). Same-account evaluation logic with permissions boundaries, resource policies,
KMS key policies and role trust policies. Anything it cannot resolve is CONDITIONAL, never ALLOW.
See `evaluate.py` for what is and is not modelled.
"""

from pathtrace.iam_eval.evaluate import DEFAULT_CONTEXT, IamEvaluator, Verdict

__all__ = ["DEFAULT_CONTEXT", "IamEvaluator", "Verdict"]
