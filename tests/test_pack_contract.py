from context_eval.pack_contract import PACK_MANIFEST_MAJOR, PackFailure, compatibility_failure


def test_compatible_major_is_accepted_and_incompatible_is_structured():
    assert (
        compatibility_failure(
            phase="manifest",
            field="contract.major",
            major=PACK_MANIFEST_MAJOR,
            supported=1,
            capture_time="now",
        )
        is None
    )
    failure = compatibility_failure(
        phase="manifest", field="contract.major", major=2, supported=1, capture_time="now"
    )
    assert (
        isinstance(failure, PackFailure)
        and failure.field == "contract.major"
        and "incompatible" in failure.reason
    )


def test_additive_evidence_does_not_change_core_output_names():
    from context_eval.contract import STANDARD_OUTPUTS
    from context_eval.evidence import extension_evidence

    assert "extension_results" in extension_evidence(PackFailure("x", "y", "z", "now"))
    assert tuple(STANDARD_OUTPUTS) == (
        "normalized_run.json",
        "normalized_transcript.jsonl",
        "workspace_artifacts_manifest.json",
        "execution_result.json",
    )
