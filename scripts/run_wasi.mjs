// Run a wasm32-wasip1 module under Node's WASI (V8 TurboFan), e.g. the
// privacy crate's `verify_cost` example (docs/BENCHMARKING.md, B1).
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

const [, , path, ...args] = process.argv;
if (!path) {
  console.error("usage: node scripts/run_wasi.mjs <module.wasm> [args...]");
  process.exit(2);
}
const wasi = new WASI({ version: "preview1", args: [path, ...args], env: {} });
const module = await WebAssembly.compile(await readFile(path));
wasi.start(await WebAssembly.instantiate(module, wasi.getImportObject()));
