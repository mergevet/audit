# Engine clean-room notice

The autonomous audit engine under `engine/` is an independent, from-scratch
implementation written for MergeVet. It is not a fork and contains no copied
source code, prompts, fixtures or documentation text from any third-party
project.

The dual-graph planner/worker model is a general architectural pattern; the
Go types, storage format, planner, tools, guards, proxy, verification loop and
surface adapters in this directory are original MergeVet code.

License: AGPL-3.0 (see `LICENSE` at the repository root), © MergeVet.
