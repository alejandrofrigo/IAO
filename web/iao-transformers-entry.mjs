import { pipeline, env } from "@huggingface/transformers";

// Serve the inference engine and ONNX Runtime WASM from IAOGPT itself.
env.backends.onnx.wasm.wasmPaths = "./onnxruntime/";
globalThis.IAOGPTTransformers = Object.freeze({ pipeline, env });
