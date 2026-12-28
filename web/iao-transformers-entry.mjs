import { pipeline, env } from "@huggingface/transformers";
import { verifyModelResponse } from "./iao-model-integrity.mjs";

// Serve the inference engine and ONNX Runtime WASM from IAOGPT itself.
env.backends.onnx.wasm.wasmPaths = "./onnxruntime/";
globalThis.IAOGPTTransformers = Object.freeze({ pipeline, env, verifyModelResponse });
