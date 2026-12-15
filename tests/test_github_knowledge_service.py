from tools.github_knowledge_service import parse_command, render_result


def test_parse_search_command():
    assert parse_command("/iao search recuperación de tareas") == (
        "search",
        "recuperación de tareas",
    )


def test_parse_help_command():
    assert parse_command("/iao help") == ("help", "")


def test_reject_arbitrary_commands_and_oversized_queries():
    assert parse_command("/iao run rm -rf /") is None
    assert parse_command("/iao search x") is None
    assert parse_command("/iao search " + ("x" * 501)) is None


def test_render_result_discloses_local_search_and_provenance():
    result = {
        "items": [{
            "title": "Runbook",
            "document_id": "backup-runbook",
            "source_hash": "sha256:abc123",
            "snippet": "Restore the verified backup.",
        }]
    }
    rendered = render_result("backup", result, "PASS")
    assert "knowledge.search" in rendered
    assert "SHA-256" in rendered
    assert "no es una respuesta generada por un LLM" in rendered
    assert "backup-runbook.txt" in rendered
