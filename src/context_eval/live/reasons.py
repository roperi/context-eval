"""One plain sentence for an attempt whose checks did not hold.

The raw detail (error codes, protocol frames) stays in the attempt's evidence.
Nothing here is shown to the user as protocol text.
"""

from __future__ import annotations

# Ordered: the first matching code names the reason.
_SENTENCES = (
    (("retention-unsafe", "native-unsafe-retained",
      "native-unsafe", "native-metadata-unsafe", "native-discovery-unsafe",
      "unsafe-content", "unsafe-partial"),
     "The privacy scan flagged the agent's transcript, so the transcript is kept private "
     "and will not be published."),
    (("native-evidence-incomplete", "native-transfer-incomplete", "native-identity-missing",
      "native-identity-mismatch", "native-graph-unconfirmed", "native-exit-unconfirmed",
      "native-size-mismatch", "native-digest-mismatch", "native-input-uncertain"),
     "The agent's own record of what it did is incomplete, so it cannot be fully checked."),
    # Withheld for either reason (a flagged scan or incomplete evidence), so it says neither.
    (("retention-unacknowledged",),
     "The transcript is kept private and will not be published."),
    (("native-witness-unsafe",),
     "The privacy scan did not clear the agent's saved record, so the attempt stopped "
     "before the hidden test ran."),
    (("harness-identity-unobserved", "harness-identity-mismatch"),
     "The harness version that ran could not be confirmed."),
    (("lifetime-exceeded",), "The attempt ran longer than its time limit."),
    (("verifier-unavailable", "verifier-unparseable", "verifier-process-failed"),
     "The grader did not give a clear answer."),
)

FALLBACK = ("One of the attempt's own checks did not hold; the details are in its "
            "evidence folder.")

COUNTS_NOTE = (
    "A hidden-test result still counts in the per-setup totals and in the decision when "
    "the checks above did not hold, because the grader's verdict does not depend on them.")


def codes_of(errors) -> list[str]:
    return [str(item.get("code")) for item in (errors or [])
            if isinstance(item, dict) and item.get("code")]


def plain_reason(errors) -> str:
    """The one sentence for the first matching error code, else the fallback."""
    codes = set(codes_of(errors))
    for names, sentence in _SENTENCES:
        if codes.intersection(names):
            return sentence
    return FALLBACK


def deletion_reason(attempt: dict, cleanup: dict) -> str | None:
    """The sentence for a sandbox whose deletion was not confirmed when the attempt ended."""
    if (attempt.get("cleanup") or {}).get("confirmed") is not False:
        return None
    if cleanup.get("confirmed") is True:
        return ("Daytona was still deleting a sandbox when the attempt ended; the clean-up "
                "step later confirmed it is gone.")
    if (attempt.get("cleanup") or {}).get("timed_out") is True:
        return ("Daytona was still deleting a sandbox when the wait ran out, so it is not "
                "confirmed gone; run the clean-up cell later and check your Daytona account.")
    return ("A sandbox was not confirmed deleted when the attempt ended; run the clean-up "
            "cell and check your Daytona account.")
