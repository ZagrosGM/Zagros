"""#20 (security report finding 3): the RQ build queue must default to JSON.

RQ's default serializer is pickle. Whoever can write to Redis could then have
the build worker (root, host network, worker token) unpickle arbitrary
objects, and the panel unpickled job data too. The panel now defaults to
``rq.serializers.JSONSerializer``; ``ZAGROS_BUILD_QUEUE_SERIALIZER=pickle``
remains available as an explicit opt-out for a worker image that predates
JSON support. Reads stay dual-mode in both directions.
"""
from __future__ import annotations

import importlib.util

import pytest

pytestmark = pytest.mark.skipif(
    importlib.util.find_spec("rq") is None, reason="rq not installed")


def _queue(monkeypatch, value: str | None):
    from app.builder import queue

    if value is None:
        monkeypatch.delenv("ZAGROS_BUILD_QUEUE_SERIALIZER", raising=False)
    else:
        monkeypatch.setenv("ZAGROS_BUILD_QUEUE_SERIALIZER", value)
    return queue


def test_default_serializer_is_json_not_pickle(monkeypatch) -> None:
    queue = _queue(monkeypatch, None)
    assert queue._serializer_name() == "json"
    serializer, fallback = queue._serializer_classes()
    from rq.serializers import JSONSerializer

    assert serializer is JSONSerializer
    assert fallback is None


@pytest.mark.parametrize("value", ["json", "JSON", "1", "true", "yes", ""])
def test_json_ish_values_select_json(monkeypatch, value) -> None:
    queue = _queue(monkeypatch, value)
    assert queue._serializer_name() == "json"
    serializer, _ = queue._serializer_classes()
    from rq.serializers import JSONSerializer

    assert serializer is JSONSerializer


@pytest.mark.parametrize("value", ["pickle", "0", "false", "no", "off"])
def test_pickle_is_an_explicit_opt_out(monkeypatch, value) -> None:
    queue = _queue(monkeypatch, value)
    assert queue._serializer_name() == "pickle"
    # None = RQ's own default (pickle)
    assert queue._serializer_classes() == (None, None)


def test_dual_mode_read_tries_both_serializers(monkeypatch) -> None:
    """A switch never strands queued jobs: fetch tries the configured
    serializer first and the other one second."""
    queue = _queue(monkeypatch, None)
    attempts: list[object] = []

    class Job:
        @staticmethod
        def fetch(job_id, connection=None, serializer=None):
            attempts.append(serializer)
            if serializer is None:
                return {"payload": True}
            raise ValueError("not json")

    assert queue._fetch_job(Job, "build-1", object()) == {"payload": True}
    assert len(attempts) == 2
    assert attempts[0] is not None and attempts[1] is None


def test_enqueue_uses_the_json_serializer(monkeypatch) -> None:
    """The Queue constructed by BuildQueue.enqueue must carry JSONSerializer."""
    queue = _queue(monkeypatch, None)
    from rq.serializers import JSONSerializer

    import rq

    seen: dict[str, object] = {}

    class FakeJob:
        id = "build-x"

    class FakeQueue:
        def __init__(self, name, connection=None, serializer=None):
            seen["serializer"] = serializer

        def enqueue(self, *args, **kwargs):
            seen["enqueued"] = True
            return FakeJob()

    monkeypatch.setattr(rq, "Queue", FakeQueue, raising=False)
    bq = queue.BuildQueue("redis://127.0.0.1:6379/0")
    monkeypatch.setattr(bq, "_connection", lambda: object())
    job_id = bq.enqueue(queue_name="zagros-build", payload={"a": 1})
    assert job_id == "build-x"
    assert seen["serializer"] is JSONSerializer
    assert seen.get("enqueued") is True
