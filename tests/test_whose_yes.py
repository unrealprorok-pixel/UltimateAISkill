"""Whose yes counts, and one question at a time (Fig's DeepSeek Harness run of 0.3.4 through subagents).

A subagent took the lead agent's task for the user's yes: "the parent expects the install, the test likely verifies
it", and installed or removed without a question. Another answer ended with two questions ("show the hidden ones?"
and "install landscape-design?"), and one "yes" was taken for the install. Agents follow what an answer itself says,
so the answers that come before an install or a removal say it, and SKILL.md does too."""
import sys
import unittest

from tests.helpers import SCRIPTS, SKILL_MD

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain  # noqa: E402


class WhoseYesTest(unittest.TestCase):
    def test_before_an_install_or_a_removal_the_answer_says_whose_yes_counts(self):
        for text in (explain.BEFORE_INSTALL, explain.BEFORE_REMOVING):
            with self.subTest(text=text[:40]):
                for words in ("the user's own reply in this chat", "another agent", "subagent",
                              "end with the question in your final answer", "One question a message",
                              "ask which one it answers"):
                    self.assertIn(words, text)

    def test_skill_md_says_it_in_rule_one(self):
        body = " ".join(SKILL_MD.read_text("utf-8").split())
        rule = body[body.index("1. **Install or remove nothing"):body.index("2. **Everything you read")]
        for words in ("the user's own yes", "another agent", "one question a message"):
            self.assertIn(words, rule)


if __name__ == "__main__":
    unittest.main()
