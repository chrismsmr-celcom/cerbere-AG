from agentguard.lineage import build_provenance_records


def test_lineage_records_hash_values_and_link_result_to_input(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_LINEAGE_HMAC_KEY", raising=False)
    input_records = build_provenance_records(
        {"customer": "customer-sensitive-value-123"},
        source="tool.input:crm.lookup",
        classification="CONFIDENTIAL",
        transformation="observed_input",
    )
    result_records = build_provenance_records(
        {"customer": "customer-sensitive-value-123"},
        source="tool.result:crm.lookup",
        classification="UNTRUSTED",
        transformation="observed_result",
        parent_data_ids=[r["data_id"] for r in input_records],
    )
    assert input_records[0]["data_id"] == result_records[0]["data_id"]
    assert result_records[0]["parent_data_ids"] == [input_records[0]["data_id"]]
    assert "customer-sensitive-value-123" not in repr(result_records)
    assert result_records[0]["classification"] == "UNTRUSTED"


def test_lineage_hmac_prevents_plain_hash_identifiers(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_LINEAGE_HMAC_KEY", "test-only-lineage-key")
    records = build_provenance_records(
        "customer-sensitive-value-123",
        source="tool.result:crm.lookup",
    )
    assert records[0]["data_id"].startswith("hmac256:")
    assert "content_sha256" not in records[0]


def test_short_values_are_not_fingerprinted():
    assert build_provenance_records("ok", source="tool.result:test") == []
