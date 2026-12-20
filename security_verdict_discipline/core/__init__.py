"""Pure-Python core: it consumes Binary-Ninja-derived facts and never touches bytes.

The core takes the structured analysis a caller gathered from Binary Ninja (security-predicate
and sink call sites, each predicate with its return-value SSA facts, a dominance relation and
the deny-path reachable set of each predicate) and produces a per-handler
security-verdict-discipline report.  Nothing here imports ``binaryninja`` or reads a file; the
adapter supplies every fact.
"""
