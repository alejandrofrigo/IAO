import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const packageDist = path.resolve("node_modules/@huggingface/transformers/dist");
const outputDir = path.resolve("web/onnxruntime");
if (!fs.existsSync(packageDist)) throw new Error("TRANSFORMERS_DIST_NOT_FOUND");
fs.mkdirSync(outputDir, { recursive: true });
const assets = fs.readdirSync(packageDist).filter(name => /^ort-wasm.*\.(?:mjs|wasm)$/.test(name));
if (!assets.some(name => name.endsWith(".wasm")) || !assets.some(name => name.endsWith(".mjs"))) {
  throw new Error("ONNX_RUNTIME_WASM_ASSETS_INCOMPLETE");
}
for (const name of assets) fs.copyFileSync(path.join(packageDist, name), path.join(outputDir, name));
fs.writeFileSync(path.join(outputDir, "manifest.json"), JSON.stringify({
  schema: "IAOGPT_ONNX_RUNTIME_ASSETS_V1",
  files: assets.map(name => "./onnxruntime/" + name).sort()
}, null, 2) + "\n");
execFileSync("npx", [
  "esbuild", "web/iao-transformers-entry.mjs",
  "--bundle", "--format=iife", "--target=es2022",
  "--outfile=web/iao-transformers.bundle.js"
], { stdio: "inherit" });
console.log(JSON.stringify({ bundle: "web/iao-transformers.bundle.js", wasmAssets: assets }));
