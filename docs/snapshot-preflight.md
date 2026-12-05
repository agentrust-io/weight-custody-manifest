# Offline sharded snapshot preflight

`wcm digest-artifact SNAPSHOT --preflight-safetensors` checks the selected
`*.safetensors.index.json` before computing the unchanged artifact digest recipe.
Select `--safetensors-index relative/path.safetensors.index.json` when several
indexes exist. SDK callers may use `preflight_safetensors(Path(...))` directly,
or opt in through `artifact_digest(..., preflight_safetensors=True)`.

The nonempty `weight_map` must reference inventory files relative to its index.
Repeated shard references are valid. Missing shards, ambiguous indexes, duplicate
JSON keys, unsafe paths and Git LFS pointer placeholders fail with the affected
path. Inventory exclusions and the default refusal of symlinks are inherited
from `artifact_files`; explicitly allowed symlinks still cannot escape the root.

This checks completeness relative to one supplied index. It does not validate
safetensors internals, authorship, numerical correctness or a changing directory.
Use a stable local snapshot. The default digest remains generic and performs no
preflight, fetching, model import or execution.
