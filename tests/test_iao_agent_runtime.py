import tempfile
import unittest
from pathlib import Path

from iao_agents.kernel import DirectiveRejected
from iao_agents.runtime import AgentRuntime, CHAT_AGENT_IDS, CHAT_SKILL_IDS

class AgentRuntimeTests(unittest.TestCase):
    def test_registered_roles_and_skills_compose_system_message(self):
        runtime = AgentRuntime()
        messages = runtime.prepare_messages(
            [{"role": "user", "content": "Inspect IAO readiness"}],
            "orchestrator", ["research-first", "context-budget"],
        )
        self.assertEqual(messages[0]["role"], "system")
        self.assertIn("ROLE ID: orchestrator", messages[0]["content"])
        self.assertIn("SKILL ID: research-first", messages[0]["content"])
        self.assertIn("SKILL ID: context-budget", messages[0]["content"])
        self.assertEqual(messages[-1]["content"], "Inspect IAO readiness")

    def test_rejects_unregistered_agent_and_skill(self):
        with self.assertRaisesRegex(DirectiveRejected, "AGENT_PROFILE_NOT_ALLOWLISTED"):
            AgentRuntime.validate_selection("shell_executor", [])
        with self.assertRaisesRegex(DirectiveRejected, "SKILL_NOT_ALLOWLISTED"):
            AgentRuntime.validate_selection("orchestrator", ["untrusted-hook"])

    def test_rejects_duplicate_or_excessive_skills(self):
        with self.assertRaisesRegex(DirectiveRejected, "DUPLICATE_SKILL_ID"):
            AgentRuntime.validate_selection("orchestrator", ["research-first", "research-first"])
        with self.assertRaisesRegex(DirectiveRejected, "INVALID_SKILL_SELECTION"):
            AgentRuntime.validate_selection("orchestrator", ["research-first"] * 6)

    def test_rejects_symlinked_role_resource(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "agents").mkdir()
            (root / "skills").mkdir()
            outside = root / "outside.md"
            outside.write_text("untrusted role", encoding="utf-8")
            (root / "agents" / "iao-orchestrator.md").symlink_to(outside)
            runtime = AgentRuntime(root)
            with self.assertRaisesRegex(DirectiveRejected, "AGENT_RESOURCE_UNAVAILABLE"):
                runtime.system_instruction("orchestrator")

    def test_all_allowlisted_agents_have_role_contracts(self):
        runtime = AgentRuntime()
        for agent_id in CHAT_AGENT_IDS:
            with self.subTest(agent_id=agent_id):
                self.assertIn("IAO", runtime.system_instruction(agent_id))

    def test_all_allowlisted_skills_have_contracts(self):
        runtime = AgentRuntime()
        for skill_id in CHAT_SKILL_IDS:
            with self.subTest(skill_id=skill_id):
                self.assertIn("name:", runtime._safe_markdown(runtime.skill_dir / skill_id / "SKILL.md", 16000))

if __name__ == "__main__":
    unittest.main()
