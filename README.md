# objfast

objfast is a command-line tool for matching decompilation, built on objdiff's diff engine. It compiles your C for one function, diffs it against the original in about 20 ms, and keeps a work queue so people or AI agents can match thousands of functions in parallel.

It uses `objdiff-core` unchanged, so a function that objfast reports as matching is one objdiff reports as matching. What it adds is speed and a loop around the diff:

| Step | Usual setup | objfast |
| --- | --- | --- |
| Read the target | objdiff loads the whole split object, ~19 s for a 49 MB Xbox 360 object | `carve` splits it into one object per function once; each loads in milliseconds |
| Compile + diff one function | ~20.5 s | ~20 ms |
| Find what to work on next | by hand | `next --claim` hands out the smallest unmatched function |
| First attempt at a function | write it by hand | `seed` compiles [fast-decomp](https://github.com/DimitriFourny/fast-decomp)'s C for every function and keeps every exact match |

Measured on an Xbox 360 game of 54,000 functions with the Xbox 360 SDK compiler under [wibo](https://github.com/decompals/wibo).

## Install

1. Install Rust (1.88 or newer).
1. Run `cargo build --release -p objfast` in this repository.
   - The binary is `target/release/objfast`. Put it on your `PATH` or call it by its path.

## Quick start

This walks through a project whose target is a COFF object with one section per function. That is what [decomp-toolkit](https://github.com/encounter/decomp-toolkit) and its Xbox 360 fork [jeff](https://github.com/freeqaz/jeff) write, and what MSVC writes with `/Gy`.

### Section I - Carve the target

In this section, you will split the target object into one small object per function, so that every later check loads only the function it needs.

1. Run `objfast carve build/target.obj build/fn`.
   - It prints `carved N functions into build/fn` and writes `build/fn/<symbol>.obj` plus `build/fn/manifest.tsv`.
1. Run `objfast verify-carve build/target.obj build/fn`.
   - It loads the full object with stock objdiff and checks that every carved function renders and scores exactly the same.
   - It prints `N of N carved functions identical to the full object` and exits 0.
   - If any function differs, it lists the first 50 with the differing row. [Open an issue](https://github.com/coah80/objfast/issues) with that output.

### Section II - Describe the project

In this section, you will tell objfast how to compile one source file.

1. Create `objfast.json` at the project root:

   ```json
   {
     "compile": ["tools/wibo", "compilers/cl.exe", "/nologo", "/c", "{flags}", "/Iinclude", "/Fo{obj}", "{src}"],
     "flags": ["/O2"],
     "env": { "TMP": "{tmp}", "TEMP": "{tmp}" },
     "targets": "build/fn"
   }
   ```

   - `compile` is any command. `{src}`, `{obj}` and `{tmp}` are replaced by paths relative to the project root, and `{flags}` by the `flags` list.
   - Every key is listed under [Configuration](#configuration). [examples/xbox360-msvc](examples/xbox360-msvc) is a complete Xbox 360 setup.
1. Write one function to `src/fn/<symbol>.c`.
1. Run `objfast check src/fn/<symbol>.c`.
   - It prints `<symbol> MATCH 100.00% ...` and exits 0 when the function matches.
   - Otherwise it prints `<symbol> DIFF <percent>%` and the rows, target on the left, yours on the right. Add `--changed 2` to see only differing rows with two rows of context.
   - If you see `COMPILE ERROR` followed by the compiler's messages, fix the source and run it again.
   - If you see `no function in the object has a target`, the function's name differs from the target symbol. Name it as in `build/fn/manifest.tsv`, or pass the symbol: `objfast check src/fn/a.c <symbol>`.

### Section III - Seed every function (optional)

In this section, you will try fast-decomp's output for every function and keep the ones that already match, so that people and agents start from the rest.

1. Run `fast-decomp export <binary> --out build/fast-decomp`.
   - For Xbox 360 executables, build fast-decomp from [coah80/fast-decomp](https://github.com/coah80/fast-decomp), which adds XEX2 and PowerPC.
1. Add `"seeds": "build/fast-decomp"` to `objfast.json`.
   - Add `"symbols": "config/symbols.txt"` if you have a decomp-toolkit symbols file. Globals are then written as the target's symbol plus an offset, so their relocations match.
   - Add `"seed_header": "seed.h"` to include a header that makes fast-decomp's C dialect compile with your compiler. [examples/xbox360-msvc/include/seed.h](examples/xbox360-msvc/include/seed.h) is one for MSVC 2010.
1. Run `objfast seed`.
   - It prints the count of each outcome, for example `53883 functions tried: diff 40019, error 7260, match 6024, noseed 580`.
   - Matches are written to `src/fn/`. Every attempt stays in `build/objfast/seed/`, with the compiler errors in `<symbol>.err` and every outcome in `results.tsv`.

### Section IV - Match functions

In this section, you will run the loop that a person or an agent repeats for each function.

1. Run `objfast next --claim <your-name>`.
   - It prints the smallest unmatched function no one else holds, and claims it for 45 minutes.
1. Run `objfast ctx <symbol>`.
   - It prints the target assembly, the callees with their fast-decomp signatures, fast-decomp's C, and the path of the seed attempt to start from.
1. Edit `src/fn/<symbol>.c` and run `objfast check src/fn/<symbol>.c --changed 2` until it prints `MATCH`.
1. If you stop without a match, delete `src/fn/<symbol>.c` and run `objfast giveup <symbol> <what blocked it>`.
   - `next` skips that function from then on. Delete its file in `build/objfast/claims/` to offer it again.
1. Run `objfast report`.
   - It compiles every source under `src/`, diffs every function, and prints `code <percent>% (<matched> / <total> bytes), functions <matched> / <total> matched, ...`.
   - It writes the details to `build/objfast/progress.json`.

## Commands

| Command | What it does | Exit code |
| --- | --- | --- |
| `diff TARGET.obj BASE.obj SYMBOL [--base-symbol NAME] [--changed [N]] [--json]` | Diffs one symbol of two objects | 0 match, 1 differs |
| `carve TARGET.obj OUT_DIR` | Writes one COFF object per function section, and `manifest.tsv` | 0 |
| `verify-carve TARGET.obj CARVED_DIR` | Checks every carved function against the full object | 0 all identical, 1 otherwise |
| `check SRC.c [SYMBOL] [--changed [N]] [--json] [--keep]` | Compiles one source and diffs its functions | 0 all match, 1 differs, 2 compile error |
| `report [--jobs N] [--json]` | Compiles and diffs every source, writes `progress` | 0 |
| `seed [--jobs N] [--limit N]` | Compiles fast-decomp's C for every unmatched function, keeps matches | 0 |
| `ctx SYMBOL` | Prints everything needed to work on one function | 0 |
| `next [--claim NAME] [--count N] [--min-size N] [--max-size N]` | Lists the next unmatched functions, smallest first; claims them with `--claim` | 0, or 1 when none is left |
| `giveup SYMBOL [NOTE...]` | Marks a function as given up, with a note | 0 |

Every command exits 2 on bad usage or an error it cannot recover from, and prints `objfast: <what>` to standard error. `--keep` keeps the compiled object in `out`. `--json` prints one JSON object per function instead of rows.

## Configuration

`objfast.json` sits at the project root. Commands find it from any subdirectory. Paths are relative to the root.

| Key | Default | Meaning |
| --- | --- | --- |
| `compile` | required | The compiler command, as a list. `{src}`, `{obj}`, `{tmp}` and `{flags}` are replaced. A first element containing `/` is relative to the root. |
| `flags` | `[]` | What `{flags}` expands to |
| `overrides` | `{}` | Per-file flags: `{ "fn_82A91238": ["/O1"] }`, keyed by source file name without extension |
| `env` | `{}` | Environment for the compiler. Values can use the same placeholders. |
| `targets` | required | The carved objects and their `manifest.tsv` |
| `src` | `src` | Where `report` looks for `.c` and `.cpp` files |
| `matched` | `src/fn` | Where `seed` writes matches, and where `next` and `ctx` look for them |
| `out` | `build/objfast/obj` | Compiled objects |
| `tmp` | `build/objfast/tmp` | One private temporary directory per compile |
| `progress` | `build/objfast/progress.json` | Written by `report` |
| `claims` | `build/objfast/claims` | One file per claimed or given-up function |
| `seeds` | none | A fast-decomp export directory (`index.tsv`, `globals.h`, `globals.tsv`) |
| `symbols` | none | A decomp-toolkit `symbols.txt`, for function names and global symbols |
| `seed_header` | none | A header `seed` includes at the top of every attempt |
| `seed_work` | `build/objfast/seed` | `seed`'s attempts, errors and `results.tsv` |

`manifest.tsv` has one line per carved section: symbol, size in hex, path, and `function` or `label`. Only `function` lines count toward progress. Targets made by another tool work too, as long as each one is `<symbol>.obj` in `targets` and is listed in the manifest.

## Troubleshooting

<details>
<summary>Every compile takes a second or more under wibo</summary>

wibo looks up paths case-insensitively, and it lists the temporary directory each time it does. A system `/tmp` with many entries makes every compile slow. Set `"env": { "TMP": "{tmp}", "TEMP": "{tmp}" }` so each compile gets its own empty directory. On one machine this took a compile from 1.8 s to 0.02 s, with the same object out.

</details>

<details>
<summary><code>no objfast.json in this directory or any parent</code></summary>

Run the command from inside the project, or create `objfast.json` at its root.

</details>

<details>
<summary><code>&lt;symbol&gt; not in &lt;path&gt;</code></summary>

`ctx` and `check` read `targets/<symbol>.obj`. Check the name in `manifest.tsv`; names are case-sensitive.

</details>

<details>
<summary><code>seeds must be a fast-decomp export directory</code></summary>

`seeds` must point at the directory `fast-decomp export --out` wrote, the one holding `index.tsv`.

</details>

## How it stays correct

- The diff is `objdiff-core` as published, with no changes. objfast only calls it.
- `verify-carve` proves that carving changes nothing: for every function, the rendered rows, the size and the score against the full object are identical. Jump tables that decomp-toolkit puts in their own `.text$dup` sections are copied into each carved object, along with their section names, since objdiff's score depends on both.
- `seed` keeps a file only when `check` would print `MATCH` for it.

## Limits

- `carve` reads COFF only. For ELF projects, make per-function targets with another tool and write the manifest yourself.
- `seed` translates fast-decomp's C: function and global names, the header. Making it compile with your compiler is the `seed_header`'s job, and functions that use 128-bit vector types or unresolved arguments do not compile.
- Claims are files. Every agent must share the same project directory.
