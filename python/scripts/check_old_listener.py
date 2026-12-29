"""A released old listener still records a failed run with this library.

capsule-evidence 0.27.0 seals a failed crew or chain as "errored" with no effect
and only warns when sealing fails, so a stricter seal() drops the record without
failing anything. CI installs that release, then this checkout over its library,
and runs this. No model is called: both frameworks get a fake one.
"""

from __future__ import annotations

import sys
import tempfile
import warnings
from importlib.metadata import version
from pathlib import Path

from capsule_evidence.adapters.crewai_listener import CapsuleEventListener
from capsule_evidence.adapters.langchain_listener import LangChainCapsuleListener
from capsule_evidence.ledger import read_ledger
from crewai import Agent, Crew, Task
from crewai.events import crewai_event_bus
from crewai.llms.base_llm import BaseLLM
from langchain_core.language_models.fake_chat_models import FakeListChatModel
from langchain_core.runnables import RunnableLambda

from agent_action_capsule import verify

OLD = "0.27.0"


class DownModel(BaseLLM):
    def call(self, *args, **kwargs):
        raise RuntimeError("the model is down")


def failed_chain(ledger: str) -> None:
    def fail(_):
        raise ValueError("the chain failed")

    handler = LangChainCapsuleListener(operator="op", developer="dev", ledger=ledger)
    chain = FakeListChatModel(responses=["ok"]) | RunnableLambda(fail)
    try:
        chain.invoke("go", config={"callbacks": [handler]})
    except ValueError:
        return
    raise SystemExit("the chain did not fail")


def failed_crew(ledger: str) -> None:
    listener = CapsuleEventListener(operator="op", developer="dev", ledger=ledger)
    agent = Agent(role="r", goal="g", backstory="b", llm=DownModel(model="fake"), max_retry_limit=0)
    crew = Crew(agents=[agent], tasks=[Task(description="d", expected_output="e", agent=agent)])
    try:
        crew.kickoff()
    except RuntimeError:
        crewai_event_bus.flush()
        assert listener is not None
        return
    raise SystemExit("the crew did not fail")


def check(ledger: Path, failed: str) -> None:
    records = [entry.get("capsule", entry) for entry in read_ledger(ledger)]
    actions = [record["action_id"].split("/")[0] for record in records]
    matches = [record for record, action in zip(records, actions) if action == failed]
    if len(matches) != 1:
        raise SystemExit(f"{ledger.name}: no single {failed} record; the ledger holds {actions}")
    record = matches[0]
    result = verify(record)
    codes = [finding.code for finding in result.findings]
    if not result.ok or "effect" in record or "errored_effect_unknown" not in codes:
        raise SystemExit(f"{ledger.name}: {failed} is not the expected record: ok={result.ok} {codes}")
    print(f"{failed}: written, verify ok, {codes}")


def main() -> None:
    if version("capsule-evidence") != OLD:
        raise SystemExit(f"needs capsule-evidence {OLD}, found {version('capsule-evidence')}")
    with tempfile.TemporaryDirectory() as work, warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        chain, crew = Path(work) / "chain", Path(work) / "crew"
        failed_chain(str(chain))
        failed_crew(str(crew))
        check(chain, "chain_failed")
        check(crew, "crew_kickoff_failed")
    failures = [str(w.message) for w in caught if "failed to seal" in str(w.message)]
    if failures:
        raise SystemExit(f"a listener dropped a record: {failures}")
    warned = sum(issubclass(w.category, FutureWarning) and "errored_effect_unknown" in str(w.message) for w in caught)
    if warned != 2:
        raise SystemExit(f"expected a FutureWarning for each failed run, got {warned}")
    print("check_old_listener: passed")


if __name__ == "__main__":
    sys.exit(main())
