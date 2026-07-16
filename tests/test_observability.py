from agentic_soc.observability import ObservationRuntime


def test_in_memory_observation_buffer_is_bounded() -> None:
    runtime = ObservationRuntime(max_events=2)

    runtime.record("event", sequence=1)
    runtime.record("event", sequence=2)
    runtime.record("event", sequence=3)

    assert [item["sequence"] for item in runtime.attributes["event"]] == [2, 3]
