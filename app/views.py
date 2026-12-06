"""Display helpers the old pages still kept (unknowns, until 458b) use: the run-state word and the run notice. Presentation
only: nothing here opens a file. The rest (stage words, lights, times, a stage's counts) went with the run page (NEXT 458a);
/ui says them from the feed (app/static/ui)."""
from app.rundata import COMPLETE
from scanengine.run import left_out_labels
from scanengine.text import plural              # re-exported: templates use it as a filter

__all__ = ["plural"]                            # the re-export is this module's public surface (app/console.py's filter)

# A run goes running -> done | partial | stopped | interrupted; failed is the manager's word for an
# engine that died before it could write a final run.json (Task 3), and unreadable is its word for a
# run folder whose run.json it cannot parse at all (item 7: listed, never hidden). starting is never
# in a run.json: it is what the pages call a run this console launched whose engine has not written
# its folder yet, and imported is a harness run `scan import-harness` recorded (item 9: it has no
# stages of its own, so it can never claim a scan happened).
RUN_LABELS = {"starting": "Starting", "running": "Running", "done": "Done", "partial": "Partial",
              "stopped": "Stopped", "interrupted": "Interrupted", "failed": "Failed",
              "unreadable": "unreadable run", "imported": "Imported"}
# scanengine.pipeline.POST_STAGES: advisory, and a failure there is not a failed scan.
POST_STAGES = ("analyst", "report")


def failed_stages(stages: dict | None) -> list[str]:
    """The scan stages a run.json body says failed, in its own order — the ones a `partial` run is
    partial for. The two advisory post stages are left out, as the engine leaves them out."""
    if not isinstance(stages, dict):
        return []
    return [name for name, stage in stages.items()
            if name not in POST_STAGES and isinstance(stage, dict)
            and stage.get("state") in ("failed", "partial")]


def run_notice(state: dict | None) -> dict:
    """The keys an artefact page (the unknowns page, until 458b) needs to say anything about the run it is
    showing, for a template to spread straight into its context.

    `run_finished` is whether this run is over at all: the states app/rundata.py COMPLETE lists, so
    a page cannot tell a reader a run is still being written when it has written all it ever will —
    a `partial` run finished and an import (`imported`, no stages of its own) finished too.
    `partial_failed` is the scan stages a `partial` run failed, which such a page names instead, in
    the same words /ui uses: the amber light alone does not say which part of the network
    was never looked at. Every other state — `running`, `stopped`, `interrupted`, a word from a
    newer engine — is one where the artefacts really may be incomplete, so those pages keep saying
    so."""
    word = state.get("state") if isinstance(state, dict) else None
    return {"run_finished": word in COMPLETE,
            "partial_failed": (failed_stages(state.get("stages")) if word == "partial" else []),
            # NEXT 277 (review 2cd2bf2c MINOR 2): the stages a time budget left out, each with why
            "partial_left_out": (left_out_labels(state.get("stages")) if word == "partial" else [])}


def run_label(state: str) -> str:
    """A run state as a word; a state from a newer engine is shown as it is."""
    return RUN_LABELS.get(state, state)
