import math

import pytest

from omega.federated_learning import (
    FederatedLearningError,
    aggregate_fedavg,
)


def _updates():
    return [
        {
            "participant_id": "peer-a",
            "num_examples": 1,
            "parameters": {"layer.weight": [1.0, 3.0], "layer.bias": [2.0]},
        },
        {
            "participant_id": "peer-b",
            "num_examples": 3,
            "parameters": {"layer.weight": [5.0, 7.0], "layer.bias": [6.0]},
        },
    ]


def test_fedavg_uses_sample_weighted_mean_and_emits_round_digest():
    result = aggregate_fedavg(_updates(), round_id="round-1")
    assert result["model"] == {
        "layer.weight": [4.0, 6.0],
        "layer.bias": [5.0],
    }
    assert result["participants"] == ["peer-a", "peer-b"]
    assert result["total_examples"] == 4
    assert len(result["digest"]) == 64


def test_fedavg_is_deterministic_independent_of_update_order():
    first = aggregate_fedavg(_updates(), round_id="round-1")
    second = aggregate_fedavg(list(reversed(_updates())), round_id="round-1")
    assert first == second


@pytest.mark.parametrize(
    ("updates", "error"),
    [
        ([], "FEDERATED_ROUND_EMPTY"),
        (
            [_updates()[0], _updates()[0]],
            "FEDERATED_PARTICIPANT_ID_INVALID_OR_DUPLICATE",
        ),
        (
            [_updates()[0], {
                "participant_id": "peer-b",
                "num_examples": 1,
                "parameters": {"other.layer": [1.0]},
            }],
            "FEDERATED_PARAMETER_SCHEMA_MISMATCH",
        ),
        (
            [{
                "participant_id": "peer-a",
                "num_examples": 1,
                "parameters": {"layer.weight": [math.nan]},
            }],
            "FEDERATED_PARAMETER_VALUE_NONFINITE",
        ),
        (
            [{
                "participant_id": "peer-a",
                "num_examples": True,
                "parameters": {"layer.weight": [1.0]},
            }],
            "FEDERATED_EXAMPLE_COUNT_INVALID",
        ),
        (
            [{
                "participant_id": "peer-a",
                "num_examples": 1,
                "parameters": {"layer.weight": [True]},
            }],
            "FEDERATED_PARAMETER_VALUE_INVALID",
        ),
    ],
)
def test_fedavg_rejects_invalid_or_inconsistent_updates(updates, error):
    with pytest.raises(FederatedLearningError, match=error):
        aggregate_fedavg(updates, round_id="round-invalid")


def test_fedavg_enforces_participant_and_example_bounds():
    with pytest.raises(FederatedLearningError, match="FEDERATED_PARTICIPANT_LIMIT_EXCEEDED"):
        aggregate_fedavg(_updates(), round_id="round-1", max_participants=1)
    with pytest.raises(FederatedLearningError, match="FEDERATED_EXAMPLE_COUNT_INVALID"):
        aggregate_fedavg(_updates(), round_id="round-1", max_examples_per_participant=2)


def test_fedavg_rejects_shape_mismatch_and_malformed_schema():
    bad_shape = _updates()
    bad_shape[1]["parameters"]["layer.bias"] = [1.0, 2.0]
    with pytest.raises(FederatedLearningError, match="FEDERATED_PARAMETER_SHAPE_MISMATCH"):
        aggregate_fedavg(bad_shape, round_id="round-1")
    with pytest.raises(FederatedLearningError, match="FEDERATED_UPDATE_SCHEMA_INVALID"):
        aggregate_fedavg([{"participant_id": "peer-a"}], round_id="round-1")
