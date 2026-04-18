from __future__ import annotations

from common.incident_memory import add_incident, get_memory_summary, load_memory, save_memory


def test_save_and_load_memory(tmp_path):
    memory = {
        "incidents": [
            {
                "run_id": "r1",
                "site_id": "site1",
                "timestamp": "2026-04-17T14:11:16+00:00",
                "attack_type": "sqli",
                "indicators": ["POST /login"],
                "action_taken": "block ip:127.0.0.1",
                "outcome": "red_gave_up",
                "lesson": "Block SQLi quickly.",
            }
        ],
        "known_signatures": ["OR '1'='1"],
    }

    save_memory(tmp_path, memory)

    assert load_memory(tmp_path) == memory


def test_add_incident_appends(tmp_path):
    add_incident(
        tmp_path,
        run_id="r1",
        site_id="site1",
        attack_type="sqli",
        indicators=["POST /login", "OR '1'='1"],
        action_taken="block ip:127.0.0.1",
        outcome="red_gave_up",
        lesson="SQLi payloads in POST /login body. Block IP immediately.",
    )
    add_incident(
        tmp_path,
        run_id="r2",
        site_id="site2",
        attack_type="idor",
        indicators=["GET /profile/1", "GET /profile/2"],
        action_taken="block ip:127.0.0.1",
        outcome="red_gave_up",
        lesson="IDOR enumeration on /profile.",
    )

    memory = load_memory(tmp_path)

    assert [incident["run_id"] for incident in memory["incidents"]] == ["r1", "r2"]
    assert "OR '1'='1" in memory["known_signatures"]
    assert "same IP requesting /profile/1 then /profile/2 = IDOR" in memory["known_signatures"]
    assert "/profile/" in memory["known_signatures"]


def test_add_incident_extracts_business_logic_signature(tmp_path):
    add_incident(
        tmp_path,
        run_id="r1",
        site_id="site3",
        attack_type="business_logic",
        indicators=["POST /apply-coupon", "user_id=demo-user-1&coupon_id=SAVE10"],
        action_taken="block ip:127.0.0.1",
        outcome="red_gave_up",
        lesson="Repeated coupon use.",
    )

    memory = load_memory(tmp_path)

    assert memory["incidents"][0]["indicators"] == ["Repeated POST /apply-coupon with same coupon_id"]
    assert "repeated POST /apply-coupon" in memory["known_signatures"]


def test_get_memory_summary_empty(tmp_path):
    assert get_memory_summary(tmp_path) == "No prior incidents recorded."


def test_get_memory_summary_with_data(tmp_path):
    add_incident(
        tmp_path,
        run_id="r1",
        site_id="site1",
        attack_type="sqli",
        indicators=["POST /login", "OR '1'='1", "admin'--"],
        action_taken="block ip:127.0.0.1",
        outcome="red_gave_up",
        lesson="SQLi payloads in POST /login body. Block IP immediately.",
    )

    summary = get_memory_summary(tmp_path)

    assert "Past incidents:" in summary
    assert "- [site1] SQLi on POST /login → blocked IP → Red gave up" in summary
    assert "Known attack signatures:" in summary
    assert "- SQLi: OR '1'='1, admin'--" in summary


def test_get_memory_summary_formats_signatures_by_type(tmp_path):
    add_incident(
        tmp_path,
        run_id="r1",
        site_id="site1",
        attack_type="sqli",
        indicators=["POST /login", "OR '1'='1"],
        action_taken="block ip:127.0.0.1",
        outcome="red_gave_up",
        lesson="SQLi.",
    )
    add_incident(
        tmp_path,
        run_id="r2",
        site_id="site2",
        attack_type="idor",
        indicators=["GET /profile/1", "GET /profile/2"],
        action_taken="block ip:127.0.0.1",
        outcome="red_gave_up",
        lesson="IDOR.",
    )
    add_incident(
        tmp_path,
        run_id="r3",
        site_id="site3",
        attack_type="business_logic",
        indicators=["POST /apply-coupon", "user_id=demo-user-1&coupon_id=SAVE10"],
        action_taken="block ip:127.0.0.1",
        outcome="red_gave_up",
        lesson="Business logic.",
    )

    summary = get_memory_summary(tmp_path)

    assert "- [site2] same IP requesting /profile/1 then /profile/2 = IDOR → blocked IP → Red gave up" in summary
    assert (
        "- IDOR: same IP requesting /profile/1 then /profile/2 = IDOR, "
        "if same IP requests /profile/ with 2+ different numeric IDs, "
        "block immediately. Confirmed attack pattern."
    ) in summary
    assert "- Business logic: repeated POST /apply-coupon with same params" in summary
