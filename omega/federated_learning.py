"""Bounded, deterministic FedAvg aggregation for opt-in federation rounds.

This module aggregates client model updates only. It does not collect training
examples, inspect client datasets, claim differential privacy, or provide
secure aggregation. Deployments must exchange updates only with explicitly
consenting, authenticated participants.
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Mapping, Sequence

MAX_PARTICIPANTS = 64
MAX_EXAMPLES_PER_PARTICIPANT = 1_000_000
MAX_PARAMETERS = 100_000
MAX_PARAMETER_NAME = 128


class FederatedLearningError(ValueError):
    """A fail-closed federated-round validation or aggregation error."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def aggregate_fedavg(
    updates: Sequence[Mapping[str, Any]],
    *,
    round_id: str,
    max_participants: int = MAX_PARTICIPANTS,
    max_examples_per_participant: int = MAX_EXAMPLES_PER_PARTICIPANT,
    max_parameters: int = MAX_PARAMETERS,
) -> dict[str, Any]:
    """Aggregate client model parameters using sample-count-weighted FedAvg.

    Each update must contain exactly participant_id, num_examples and
    parameters. Parameters are named vectors of finite numeric values. The
    returned digest commits to the canonical round result.
    """
    if not isinstance(round_id, str) or not round_id or len(round_id) > 128:
        raise FederatedLearningError("FEDERATED_ROUND_ID_INVALID")
    if not isinstance(updates, (list, tuple)) or not updates:
        raise FederatedLearningError("FEDERATED_ROUND_EMPTY")
    if (
        isinstance(max_participants, bool) or not isinstance(max_participants, int)
        or max_participants < 1 or len(updates) > max_participants
    ):
        raise FederatedLearningError("FEDERATED_PARTICIPANT_LIMIT_EXCEEDED")
    if (
        isinstance(max_examples_per_participant, bool)
        or not isinstance(max_examples_per_participant, int)
        or max_examples_per_participant < 1
    ):
        raise FederatedLearningError("FEDERATED_EXAMPLE_LIMIT_INVALID")
    if (
        isinstance(max_parameters, bool) or not isinstance(max_parameters, int)
        or max_parameters < 1
    ):
        raise FederatedLearningError("FEDERATED_PARAMETER_LIMIT_INVALID")

    normalized: list[tuple[str, int, dict[str, tuple[float, ...]]]] = []
    participant_ids: set[str] = set()
    expected_names: set[str] | None = None
    expected_lengths: dict[str, int] | None = None
    parameter_total = 0

    for update in updates:
        if not isinstance(update, Mapping) or set(update) != {
            "participant_id", "num_examples", "parameters",
        }:
            raise FederatedLearningError("FEDERATED_UPDATE_SCHEMA_INVALID")
        participant = update["participant_id"]
        examples = update["num_examples"]
        parameters = update["parameters"]
        if (
            not isinstance(participant, str) or not participant
            or len(participant) > 128 or participant in participant_ids
        ):
            raise FederatedLearningError("FEDERATED_PARTICIPANT_ID_INVALID_OR_DUPLICATE")
        if (
            isinstance(examples, bool) or not isinstance(examples, int)
            or examples < 1 or examples > max_examples_per_participant
        ):
            raise FederatedLearningError("FEDERATED_EXAMPLE_COUNT_INVALID")
        if not isinstance(parameters, Mapping) or not parameters:
            raise FederatedLearningError("FEDERATED_PARAMETERS_INVALID")

        names = set(parameters)
        if any(
            not isinstance(name, str) or not name or len(name) > MAX_PARAMETER_NAME
            for name in names
        ):
            raise FederatedLearningError("FEDERATED_PARAMETER_NAME_INVALID")
        if expected_names is None:
            expected_names = names
            expected_lengths = {}
        elif names != expected_names:
            raise FederatedLearningError("FEDERATED_PARAMETER_SCHEMA_MISMATCH")

        vectors: dict[str, tuple[float, ...]] = {}
        for name in sorted(names):
            raw_vector = parameters[name]
            if not isinstance(raw_vector, (list, tuple)) or not raw_vector:
                raise FederatedLearningError("FEDERATED_PARAMETER_VECTOR_INVALID")
            if expected_lengths is not None:
                expected_length = expected_lengths.get(name)
                if expected_length is not None and len(raw_vector) != expected_length:
                    raise FederatedLearningError("FEDERATED_PARAMETER_SHAPE_MISMATCH")
                expected_lengths[name] = len(raw_vector)
            values: list[float] = []
            for raw_value in raw_vector:
                if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
                    raise FederatedLearningError("FEDERATED_PARAMETER_VALUE_INVALID")
                value = float(raw_value)
                if not math.isfinite(value):
                    raise FederatedLearningError("FEDERATED_PARAMETER_VALUE_NONFINITE")
                values.append(value)
            vectors[name] = tuple(values)

        parameter_total += sum(len(vector) for vector in vectors.values())
        if parameter_total > max_parameters * len(updates):
            raise FederatedLearningError("FEDERATED_PARAMETER_LIMIT_EXCEEDED")
        participant_ids.add(participant)
        normalized.append((participant, examples, vectors))

    assert expected_names is not None
    total_examples = sum(examples for _, examples, _ in normalized)
    if total_examples < 1:
        raise FederatedLearningError("FEDERATED_TOTAL_EXAMPLES_INVALID")

    ordered = sorted(normalized, key=lambda item: item[0])
    model: dict[str, list[float]] = {}
    for name in sorted(expected_names):
        width = len(ordered[0][2][name])
        model[name] = [
            math.fsum(
                vector[name][index] * examples
                for _, examples, vector in ordered
            ) / total_examples
            for index in range(width)
        ]

    body = {
        "schema": "IAOGPT_FEDAVG_ROUND_V1",
        "round_id": round_id,
        "participants": [participant for participant, _, _ in ordered],
        "participant_count": len(ordered),
        "total_examples": total_examples,
        "model": model,
    }
    return {**body, "digest": hashlib.sha256(_canonical(body)).hexdigest()}
