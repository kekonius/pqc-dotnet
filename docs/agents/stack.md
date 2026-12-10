# Stack

Which stack packs `stack-conventions` loads for which paths. A pack is a built-in name (`csharp`, `rust`, `python`, `typescript`, `react`) or a repo-local file under `docs/agents/packs/`. A language with no pack is named anyway; `stack-conventions` falls back to its standard idioms.

| Path | Packs |
| ---- | ----- |
| `src/` | `docs/agents/packs/csharp-recipes.md` |
| `tests/` | `docs/agents/packs/csharp-recipes.md` |
| `benchmarks/` | `docs/agents/packs/csharp-recipes.md` |

The repo-local pack stands in for the built-in `csharp` pack, which describes a modular monolith (`.Contracts` projects, NetArchTest, MassTransit, Testcontainers). This repo is a set of independent recipes, so only the local pack is mapped.
