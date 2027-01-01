from vcw.prompt.load import template

# some other caller of the session read a file
NOT_AN_AGENT = "only the mapper and the adapters read files in a vcw run"

# a path outside the tree the agent's own role reads
OUTSIDE_THE_TREE = "only files under {where} may be read"

# the model of the run cannot be sent a picture
NO_IMAGE = ("this model cannot view images or PDFs; inspect the file another way (file, identify, exiftool, "
            "pdftotext) or look at the HTML or HTTP responses instead")

# the hook itself failed: a check that cannot be made refuses the read
NOT_CHECKED = "the read could not be checked ({error})"

# every reason under the slug the hook denies with: assemble_plugin() writes this beside plugin/hooks/confine.py,
# which fills a blank itself, since nothing in that script may import vcw
REASONS = {"not-an-agent": NOT_AN_AGENT, "outside-the-tree": OUTSIDE_THE_TREE, "no-image": NO_IMAGE,
           "not-checked": NOT_CHECKED}

# the workflow's word to an adapter that has answered: the session has nothing left to do with the result
NEXT = "`vcw evaluate` records and scores this result itself. Reply with the single word done."

# the prompt each agent is dispatched with, under the name plugin/workflows/intermediary.js reads it by; the
# script fills the blanks of these itself
DOCUMENTS = {"map": "mapper/task.md", "adapt": "adapter/task.md"}


def workflow_texts() -> dict[str, str]:
    """Every text the workflow script sends, under the name it reads: the mapper's and the adapters' prompt
    documents, blanks and all, and the one sentence it ends an adapter's turn with."""
    return {**{name: template(path) for name, path in DOCUMENTS.items()}, "next": NEXT}
