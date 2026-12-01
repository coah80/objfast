# objfast

objfast is a command-line tool for matching decompilation, built on objdiff's diff engine. It compiles your C for one function, diffs it against the original in about 20 ms, and keeps a work queue so people or AI agents can match thousands of functions in parallel.

It depends on the published [`objdiff-core`](https://crates.io/crates/objdiff-core) crate, unchanged, so a function that objfast reports as matching is one objdiff reports as matching. What it adds is speed and a loop around the diff:

| Step | Usual setup | objfast |
| --- | --- | --- |
| Read the target | objdiff loads the whole split object, ~19 s for a 49 MB Xbox 360 object | `carve` splits it into one object per function once; each loads in milliseconds |
| Compile + diff one function | ~20.5 s | ~20 ms |
| Find what to work on next | by hand | `next --claim` hands out the smallest unmatched function |
| First attempt at a function | write it by hand | `seed` compiles [fast-decomp](https://github.com/DimitriFourny/fast-decomp)'s C for every function and keeps every exact match |

Measured on an Xbox 360 game of 54,000 functions with the Xbox 360 SDK compiler under [wibo](https://github.com/decompals/wibo).

## Install

1. Install Rust (1.88 or newer).
1. Run `cargo build --release` in this repository.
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
   - For each function it tries every text variant in `seed_variants` with the flags of `matched` and of every directory in `dirs`, and stops at the first exact match.
   - Matches are written to `src/fn/` (or the `dirs` directory whose flags matched). The closest attempt stays in `build/objfast/seed/`, with the compiler errors in `<symbol>.err` and every outcome in `results.tsv`: symbol, outcome, percent, flags and text variant.
   - With `seed_moves` set, it then climbs: each round tries every move on each function's best attempt and keeps the moves that raise its score. See [Seed moves](#seed-moves).
1. Run `objfast seed --resume build/objfast/results-1.tsv` after copying `results.tsv` there, when you change a move or the header.
   - Each function starts from the moves that scored best last time, tried with every flag set next to the plain `seed_variants`, so a run takes minutes instead of a full search and a new export still gets every flag set.
   - Add `--moves order,sites` to try only those moves in the first round. Later rounds use all of `seed_moves`.
1. Run `objfast seed --from DIR` to climb from C files that are already close, such as an agent's or a person's work: every `<symbol>.c` under `DIR` (searched recursively) is compiled as written and climbed with the same moves, and its rows replace that symbol's rows in `results.tsv`.
1. Run `objfast seed --seeds <other export>` to seed the functions still unmatched from a second fast-decomp export, for example one made with `--source-order --set-args`.
   - Matched functions are skipped, so runs over several exports add up.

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
| `carve TARGET.obj OUT_DIR [--names NAMES.tsv] [--data DATA.obj --symbols SYMBOLS.txt]` | Writes one COFF object per function section, and `manifest.tsv`; `--data` copies the jump tables each function references out of the data object | 0 |
| `verify-carve TARGET.obj CARVED_DIR` | Checks every carved function against the full object | 0 all identical, 1 otherwise |
| `check SRC.c [SYMBOL] [--flags "..."] [--changed [N]] [--json] [--keep]` | Compiles one source and diffs its functions | 0 all match, 1 differs, 2 compile error |
| `report [--jobs N] [--json]` | Compiles and diffs every source, writes `progress` | 0 |
| `seed [--jobs N] [--limit N] [--seeds DIR] [--resume RESULTS.tsv] [--moves a,b,...] [--from DIR] [--only NAMES.txt]` | Compiles fast-decomp's C for every unmatched function (or only the listed ones), climbs with `seed_moves`, keeps matches | 0 |
| `ctx SYMBOL` | Prints everything needed to work on one function | 0 |
| `next [--claim NAME] [--count N] [--min-size N] [--max-size N]` | Lists the next unmatched functions, smallest first; claims them with `--claim` | 0, or 1 when none is left |
| `giveup SYMBOL [NOTE...]` | Marks a function as given up, with a note | 0 |

Every command exits 2 on bad usage or an error it cannot recover from, and prints `objfast: <what>` to standard error. `--keep` keeps the compiled object in `out`. `--json` prints one JSON object per function instead of rows. `--flags "/O1 /Os"` compiles with those flags instead of the configured ones, to try another setting without editing `objfast.json`.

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
| `dirs` | `{}` | More source directories with their own flags: `{ "src/o1": ["/O1"] }`. Files there compile with those flags. `seed` tries every directory's flags and writes a match to the directory whose flags matched. |
| `out` | `build/objfast/obj` | Compiled objects |
| `tmp` | `build/objfast/tmp` | One private temporary directory per compile |
| `progress` | `build/objfast/progress.json` | Written by `report` |
| `claims` | `build/objfast/claims` | One file per claimed or given-up function |
| `seeds` | none | A fast-decomp export directory (`index.tsv`, `globals.h`, `globals.tsv`) |
| `symbols` | none | A decomp-toolkit `symbols.txt`, for function names and global symbols |
| `seed_header` | none | A header `seed` includes at the top of every attempt |
| `seed_strings` | none | An extra TSV with `address` and `text` columns (a C string literal) for strings the export's `strings.tsv` leaves out, such as short ones |
| `seed_work` | `build/objfast/seed` | `seed`'s attempts, errors and `results.tsv` |
| `seed_variants` | `[[]]` | Text variants `seed` tries for each function, in order. `[]` is fast-decomp's C as translated. `["narrow"]` turns 64-bit integer types into 32-bit ones, for 32-bit targets where fast-decomp keeps 64-bit registers. `["narrow", "float"]` also turns `double` into `float`. Adding `"tu"` puts the matched source of every function the text calls (from the directory of the flags being tried) into the same file, after `#pragma auto_inline(off)`, for compilers that allocate registers across functions of one translation unit (MSVC keeps a value in a volatile register across a call to a function it can see does not touch it); the directory is added to the include path, so a match installs unchanged. |
| `compile_batch` | none | A compiler command that takes many sources at once. `{srcs}` is replaced by the sources and `{out}` by the object directory. `seed` compiles 32 files per call with it. |
| `seed_moves` | `[]` | The moves `seed` climbs with, see [Seed moves](#seed-moves) |
| `seed_rounds` | `2` | How many climbing rounds `seed` runs. A function stops climbing when a round does not raise its score. |
| `seed_site_min` | `0` | The score a function needs before `sites` and `order` moves are tried on it |
| `seed_site_limit` | `48` | The most `sites` moves tried on one function per round |
| `seed_move_limit` | `64` | The most `order` moves tried on one function per round |
| `seed_climb_bytes` | none | Functions larger than this many bytes only get the starting variants, no climbing rounds, unless they reach `seed_climb_percent` |
| `seed_climb_percent` | `100` | A larger function whose best starting variant reaches this percent climbs anyway |

### Seed moves

A move is one rewrite of a function's text. `seed` adds one move at a time to the best attempt and keeps it when the score goes up. Listed in `seed_moves` by name:

| Move | What it changes |
| --- | --- |
| `narrow` | 64-bit integer types become 32-bit |
| `float` | `double` becomes `float` |
| `signed` | `uint32_t` becomes `int32_t` |
| `cmp-up`, `cmp-down` | `x < 6` becomes `x <= 5`, and the reverse |
| `neg-const` | A compare with a constant above `0x7fffffff` compares as signed |
| `return-this` | A function that ends with its first argument still in place returns it |
| `void-ret` | The function returns nothing; a returned call stays as a statement |
| `noarg-param` | An argument the callee does not read becomes the caller's own parameter at that position |
| `trim-args` | Trailing arguments that only pass registers through are dropped |
| `shadow-param` | A local that fast-decomp made for a parameter's home slot becomes the parameter, so `&param` lands in the home slot |
| `stack-params` | `stack_arg_N` locals that fast-decomp reads from the caller's frame (entry sp + 84, 92...) become parameters 9, 10..., with `uint32_t` placeholders for the positions between |
| `wide-args` | `int8_t` and `int16_t` casts on call arguments are dropped, so the caller passes the full register |
| `merge-locals` | Stack locals from one whose address is taken up to the next become one struct, built from their stack offsets, so the compiler keeps every field in memory like the original aggregate |
| `merge-all-locals` | Every stack local becomes one struct |
| `arm-stores`, `arm-stores-keep` | When both arms of an `if`/`else` only set temporaries that are stored right after it, the stores move into each arm (sorted by address, or in their old order), the shape the compiler sinks back out of member-wise copies |
| `hoist-then`, `hoist-else` | When both arms of an `if`/`else` end by setting the same variable to a constant or a plain name, that arm's assignment moves above the `if` (`hr = 0; if (p) ... else hr = E;`), which changes what the compiler keeps in a saved register |
| `entry-params` | A local fast-decomp declares as an argument register's value at entry (`uint32_t r4; // = r4 at entry`) becomes that parameter (`a2`), with placeholders for the ones before it: the function forwards an argument its own code never reads |
| `trim-params` | Indirect calls marked `/* likely */` lose trailing arguments that are only a leftover in their own register (`a2` as the second argument, `r5`), since the compiler treats every call as clobbering those registers |
| `pre-args` | Every call argument that is a 32-bit field or pointer load goes into its own temporary, set on the line before the call, which changes the order the compiler loads them in |
| `drop-unused` | Unused local arrays are removed |
| `reverse-locals` | Local arrays are declared in reverse order, which changes their stack offsets |
| `sites` | Per-place moves: `cmp@N` flips one constant compare, `swap@N` swaps the operands of one `+ * & \| ^ == !=`, `scmp@N` and `ucmp@N` cast both sides of one compare to signed or unsigned, `nz@N` turns one `x != 0` into `x > 0` and `x == 0` into `x <= 0`, or back, `one@N` turns it into `x >= 1` or `x < 1`, `sign@NAME` changes one variable's signedness, `flip@N` changes one type, `nar@N` narrows one 64-bit integer type to 32 bits, `mask@N` turns one `x & 0xffff` or `x & 0xff` into a `uint16_t` or `uint8_t` cast, `arm@N` negates one `if` with an `else` and swaps its arms, `grow@N` and `grow2@N` add 16 or 32 bytes to one address-taken local (a struct pad, a bigger array, or a scalar wrapped in a padded struct) for frames the target has bigger with no extra code, `hoist@N` and `hoistelse@N` do `hoist-then` or `hoist-else` at one `if`, `pre@N` puts one call argument load in a temporary on the line before the call and `pre2@N` one statement earlier |
| `order` | Per-statement moves: `move@A:B` moves the simple statement on line A to line B (within 4 lines), `inline@NAME` replaces a temporary assigned once with its expression, `rematall@N` puts the expression of every load temporary used only on line N (the run of copies just above it) into that line, so the loads happen in the order the expression reads them |

The order of independent statements changes which registers MSVC picks, so `order` matches functions whose only difference is register choice. Every kept file still has to compile to the exact bytes, so a move can't make a wrong match.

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
- `verify-carve` proves that carving changes nothing: for every function, the rendered rows, the size and the score against the full object are identical once both sides are linked (below). Jump tables that decomp-toolkit puts in their own `.text$dup` sections are copied into each carved object, along with their section names, since objdiff's score depends on both. A symbol in a section that also holds functions (decomp-toolkit's whole `.text`) is written as an external instead of copying that section.
- Before diffing, both objects are linked within the function: every relocation that points inside the function itself (a jump-table entry, a `lis`/`addi` of a case label) is resolved to its address, so a table the compiler wrote against `$LN` labels compares equal to the target's raw words. A target label is placed by the address at the end of its name (`lbl_80001234`).
- A jump table in a data section (`lbzx` from a byte table) is compared byte for byte. With `carve --data`, the carved target holds the table's bytes; our `$Tn` table is renamed to the target's name only when the bytes are identical. Otherwise the diff prints `~ table ... differs at byte N` and is not a match, since objdiff on its own pairs two tables at the start of their sections and checks only the byte its load reads.
- `seed` keeps a file only when `check` would print `MATCH` for it.

## Limits

- `carve` reads COFF only. For ELF projects, make per-function targets with another tool and write the manifest yourself.
- `seed` translates fast-decomp's C: function and global names, the header, and idioms that are plain C on the target. A float-to-integer conversion that fast-decomp spells out with a NaN check becomes a cast, a compiler-inserted trap on a zero divisor becomes a plain division, a carry mask becomes a `?:` (also when its operands are casts), `rol32(clz32(x - k), 27) & 1` becomes `k == x`, and a word doubled into 64 bits for a rotate-and-mask becomes a 32-bit mask.
- A string literal whose address falls inside a data symbol the target object references becomes that symbol (`(char *)lbl_X`), since the original code named the symbol and the compiler won't merge a literal into it. It needs `strings.tsv` from the fast-decomp export next to the seeds. When the target references a compiler-named literal (`??_C@...`) instead, an address fast-decomp printed as a number becomes the C string.
- A global the target object never names directly is written as an offset from the nearest data symbol the target builds a full address of (`addi` with `@l`), up to 4 KiB away, so `g.b` and `g.c` reached through one base register compile the same way.
- Making the rest compile with your compiler is the `seed_header`'s job: define fast-decomp's helpers (`rol32`, `as_u32`, `f64_fma`...) with your compiler's intrinsics so each one compiles to the instruction it came from. Functions that use 128-bit vector types or unresolved arguments do not compile.
- Claims are files. Every agent must share the same project directory.
