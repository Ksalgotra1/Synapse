"""Compatibility facade re-exporting mission blackboard, wait, and search tools."""

from __future__ import annotations

from synapse.tools.blackboard import (
    COVERAGE_TOOLS,
    NOTE_TOOLS,
    TODO_TOOLS,
    CoverageOutcome,
    CoverageStore,
    NotesStore,
    TodoPriority,
    TodosStore,
    TodoStatus,
    create_note,
    create_todo,
    delete_note,
    get_note,
    list_coverage,
    list_notes,
    list_todos,
    mark_todo_done,
    record_coverage,
    update_coverage,
    update_note,
    update_todo,
)
from synapse.tools.web_search import (
    WAIT_FOR_USER_TOOLS,
    WEB_SEARCH_TOOLS,
    wait_for_user,
    web_search,
)


__all__ = [
    "COVERAGE_TOOLS",
    "NOTE_TOOLS",
    "TODO_TOOLS",
    "WAIT_FOR_USER_TOOLS",
    "WEB_SEARCH_TOOLS",
    "CoverageOutcome",
    "CoverageStore",
    "NotesStore",
    "TodoPriority",
    "TodoStatus",
    "TodosStore",
    "create_note",
    "create_todo",
    "delete_note",
    "get_note",
    "list_coverage",
    "list_notes",
    "list_todos",
    "mark_todo_done",
    "record_coverage",
    "update_coverage",
    "update_note",
    "update_todo",
    "wait_for_user",
    "web_search",
]
