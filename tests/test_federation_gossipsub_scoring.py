"""Regression contracts for the pinned GossipSub scoring integration.

These tests deliberately characterize the current defaults and known upstream
gate asymmetry. Synthetic score values are test fixtures only; they are not
production reputation parameters or membership rules.
"""

import math
import unittest
from types import SimpleNamespace

from omega.federation_gossipsub import FederationGossipBus, TOPIC

try:
    from libp2p.pubsub.gossipsub import PROTOCOL_ID_V11
    from libp2p.pubsub.score import PeerScorer, ScoreParams, TopicScoreParams
except ModuleNotFoundError:
    LIBP2P_AVAILABLE = False
    PROTOCOL_ID_V11 = None
    PeerScorer = ScoreParams = TopicScoreParams = None
else:
    LIBP2P_AVAILABLE = True

requires_libp2p = unittest.skipUnless(
    LIBP2P_AVAILABLE, "py-libp2p is an optional P2P extra"
)


class _FakePubsub:
    def __init__(self, *args, **kwargs):
        self.validators = {}

    def set_topic_validator(self, topic, validator, **kwargs):
        self.validators[topic] = validator


@requires_libp2p
def test_iao_wrapper_uses_v11_and_pinned_permissive_score_defaults(tmp_path, monkeypatch):
    import libp2p.pubsub.pubsub as pubsub_module

    monkeypatch.setattr(pubsub_module, "Pubsub", _FakePubsub)
    inbox = SimpleNamespace(path=tmp_path / "evidence-inbox.sqlite3")
    bus = FederationGossipBus(host=object(), evidence_inbox=inbox)

    assert bus.router.protocols == [PROTOCOL_ID_V11]
    params = bus.router.scorer.params
    assert isinstance(params, ScoreParams)
    assert params.p1_time_in_mesh.weight == 0.0
    assert params.p2_first_message_deliveries.weight == 0.0
    assert params.p3_mesh_message_deliveries.weight == 0.0
    assert params.p4_invalid_messages.weight == 1.0
    assert params.p4_invalid_messages.cap == 5.0
    assert params.p4_invalid_messages.decay == 0.9
    assert params.p5_behavior_penalty_weight == 0.0
    assert params.p6_appl_slack_weight == 0.0
    assert params.p7_ip_colocation_weight == 0.0
    assert params.publish_threshold == -1.0
    assert params.gossip_threshold == -1.0
    assert params.graylist_threshold == -4.0
    assert params.accept_px_threshold == -1.0

    peer = object()
    scorer = bus.router.scorer
    assert scorer.score(peer, [TOPIC]) == 0.0
    assert scorer.allow_publish(peer, [TOPIC])
    assert scorer.allow_gossip(peer, [TOPIC])
    assert not scorer.is_graylisted(peer, [TOPIC])
    assert scorer.allow_px_from(peer, [TOPIC])


@requires_libp2p
def test_test_only_invalid_message_score_exercises_all_four_gates():
    params = ScoreParams(
        p4_invalid_messages=TopicScoreParams(weight=2.0, cap=10.0, decay=1.0),
        publish_threshold=-1.0,
        gossip_threshold=-1.0,
        graylist_threshold=-1.0,
        accept_px_threshold=-1.0,
    )
    scorer = PeerScorer(params)
    peer = object()
    scorer.on_invalid_message(peer, TOPIC)

    assert scorer.score(peer, [TOPIC]) == -2.0
    assert not scorer.allow_publish(peer, [TOPIC])
    assert not scorer.allow_gossip(peer, [TOPIC])
    assert scorer.is_graylisted(peer, [TOPIC])
    assert not scorer.allow_px_from(peer, [TOPIC])


@requires_libp2p
def test_test_only_global_behavior_penalty_is_applied_by_single_topic_gates():
    params = ScoreParams(
        p5_behavior_penalty_weight=1.0,
        p5_behavior_penalty_threshold=0.0,
        publish_threshold=-1.0,
        gossip_threshold=-1.0,
        graylist_threshold=-1.0,
        accept_px_threshold=-1.0,
    )
    scorer = PeerScorer(params)
    peer = object()
    scorer.penalize_behavior(peer, 5.0)

    assert scorer.score(peer, [TOPIC]) == -5.0
    assert not scorer.allow_publish(peer, [TOPIC])
    assert not scorer.allow_gossip(peer, [TOPIC])
    assert scorer.is_graylisted(peer, [TOPIC])
    assert not scorer.allow_px_from(peer, [TOPIC])


@requires_libp2p
def test_characterize_specialized_p5_penalty_single_topic_gate_gap():
    """Specialized P5 penalties affect score/PX/graylist, not publish/gossip."""
    params = ScoreParams(
        p5_behavior_penalty_weight=1.0,
        p5_behavior_penalty_threshold=0.0,
        publish_threshold=-1.0,
        gossip_threshold=-1.0,
        graylist_threshold=-1.0,
        accept_px_threshold=-1.0,
    )
    scorer = PeerScorer(params)
    peer = object()
    scorer.penalize_equivocation(peer, 5.0)

    assert scorer.score(peer, [TOPIC]) == -5.0
    assert scorer.is_graylisted(peer, [TOPIC])
    assert not scorer.allow_px_from(peer, [TOPIC])
    # Current py-libp2p v0.8.3 single-topic paths only apply behavior_penalty;
    # specialized P5 counters are omitted. This passing characterization test
    # makes the upstream asymmetry visible until it is fixed or the dependency
    # changes. It is not a desired security policy.
    assert scorer.allow_publish(peer, [TOPIC])
    assert scorer.allow_gossip(peer, [TOPIC])


@requires_libp2p
def test_characterize_p7_colocation_gate_gap_for_single_topic_publish_and_gossip():
    params = ScoreParams(
        p7_ip_colocation_weight=1.0,
        p7_ip_colocation_threshold=1,
        publish_threshold=-0.5,
        gossip_threshold=-0.5,
        graylist_threshold=-0.5,
        accept_px_threshold=-0.5,
    )
    scorer = PeerScorer(params)
    first_peer, second_peer = object(), object()
    scorer.add_peer_ip(first_peer, "8.8.8.8")
    scorer.add_peer_ip(second_peer, "8.8.8.8")

    assert scorer.score(first_peer, [TOPIC]) == -1.0
    assert scorer.is_graylisted(first_peer, [TOPIC])
    assert not scorer.allow_px_from(first_peer, [TOPIC])
    # P7 is part of score(), but the current single-topic publish/gossip
    # shortcuts use topic_score() and omit the global P7 component.
    assert scorer.allow_publish(first_peer, [TOPIC])
    assert scorer.allow_gossip(first_peer, [TOPIC])


@requires_libp2p
def test_test_only_ip_colocation_does_not_identify_or_admit_peers():
    params = ScoreParams(p7_ip_colocation_weight=1.0, p7_ip_colocation_threshold=1)
    scorer = PeerScorer(params)
    first_peer, second_peer = object(), object()
    scorer.add_peer_ip(first_peer, "8.8.4.4")
    scorer.add_peer_ip(second_peer, "8.8.4.4")

    assert scorer.ip_colocation_penalty(first_peer) == 1.0
    # The score is only a transport-health signal; this test creates no
    # identity binding, bilateral consent, membership, or capability grant.
    assert not hasattr(scorer, "membership")
    assert not hasattr(scorer, "capabilities")


@requires_libp2p
def test_live_bus_invalid_messages_progressively_close_peer_score_gates(tmp_path, monkeypatch):
    import libp2p.pubsub.pubsub as pubsub_module

    monkeypatch.setattr(pubsub_module, "Pubsub", _FakePubsub)
    inbox = SimpleNamespace(path=tmp_path / "evidence-inbox.sqlite3")
    bus = FederationGossipBus(host=object(), evidence_inbox=inbox)
    peer = object()
    scorer = bus.router.scorer

    assert scorer.allow_publish(peer, [TOPIC])
    assert scorer.allow_gossip(peer, [TOPIC])
    assert scorer.allow_px_from(peer, [TOPIC])
    assert not scorer.is_graylisted(peer, [TOPIC])

    scorer.on_invalid_message(peer, TOPIC)
    scorer.on_invalid_message(peer, TOPIC)
    assert scorer.score(peer, [TOPIC]) == -2.0
    assert not scorer.allow_publish(peer, [TOPIC])
    assert not scorer.allow_gossip(peer, [TOPIC])
    assert not scorer.allow_px_from(peer, [TOPIC])
    assert not scorer.is_graylisted(peer, [TOPIC])

    for _ in range(3):
        scorer.on_invalid_message(peer, TOPIC)
    assert scorer.score(peer, [TOPIC]) == -5.0
    assert scorer.is_graylisted(peer, [TOPIC])
